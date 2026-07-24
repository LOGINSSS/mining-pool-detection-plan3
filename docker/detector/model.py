"""
Plan3 Detector - 模型模块
加载冻结的 LPD-Miner 模型 (Word2Vec-BiLSTM Student)
"""
import os
import sys
import time
import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np
from typing import Tuple, List


# ============================================================
# Model Definition
# (复制自 distillation/bash_bilstm_两层分类器_无dropout.py)
# ============================================================

class StudentRNN(nn.Module):
    """Word2Vec + BiLSTM 学生模型"""
    def __init__(self, word2vec_dim: int, magic_x: int, labels_num: int):
        super().__init__()
        self.emb = nn.Linear(word2vec_dim, magic_x)
        self.lstm = nn.LSTM(magic_x, magic_x,
                            bidirectional=True, batch_first=True)
        self.fc1 = nn.Linear(magic_x * 2, magic_x * 2)
        self.fc2 = nn.Linear(magic_x * 2, labels_num)
        self.softmax = nn.Softmax(dim=1)
        self.log_softmax = nn.LogSoftmax(dim=1)

    def forward(self, x):
        embed = torch.tanh(self.emb(x))
        out, _ = self.lstm(embed)
        hidden = out[:, -1, :]
        x = F.relu(self.fc1(hidden))
        x = self.fc2(x)
        return self.softmax(x), self.log_softmax(x)


# ============================================================
# Word2Vec Embedding Loader
# ============================================================

class Word2VecEmbedding:
    """预加载 Word2Vec 词向量矩阵"""
    def __init__(self, w2v_model, word2vec_dim: int, device: torch.device):
        max_token_id = (max(w2v_model.wv.key_to_index.keys())
                        if w2v_model.wv.key_to_index else 0)
        matrix = np.zeros((max_token_id + 2, word2vec_dim),
                          dtype=np.float32)
        for token_id in range(max_token_id + 1):
            if token_id in w2v_model.wv:
                matrix[token_id] = w2v_model.wv[token_id]
        self.weight = torch.FloatTensor(matrix).to(device)
        self.word2vec_dim = word2vec_dim

    def lookup(self, token_ids: torch.Tensor) -> torch.Tensor:
        """token_ids: [B, L] → embeddings: [B, L, D]"""
        embeddings = self.weight[token_ids]
        return embeddings


# 训练脚本保存时类名为 RNN，pickle 反序列化需找到这个类
RNN = StudentRNN

# ============================================================
# Detector Model Wrapper
# ============================================================

class DetectorModel:
    """LPD-Miner 检测模型封装"""

    def __init__(self,
                 model_path: str,
                 word2vec_path: str,
                 word2vec_dim: int,
                 magic_x: int,
                 labels_num: int,
                 seq_length: int,
                 device: str = "cpu"):
        self.device = torch.device(device)
        self.seq_length = seq_length
        self.labels_num = labels_num

        # 加载 Word2Vec
        from gensim.models import Word2Vec
        print(f"Loading Word2Vec from {word2vec_path}...")
        w2v_model = Word2Vec.load(word2vec_path)
        self.embedding = Word2VecEmbedding(w2v_model, word2vec_dim,
                                           self.device)
        print(f"Word2Vec loaded: vocab_size={self.embedding.weight.shape[0]}")

        # 加载模型 (训练脚本 torch.save(model, ...) 保存完整对象, 非 state_dict)
        print(f"Loading model from {model_path}...")
        self.model = StudentRNN(word2vec_dim, magic_x, labels_num)
        import __main__ as _main; _main.RNN = StudentRNN; loaded = torch.load(model_path, map_location=self.device,
                            weights_only=False)
        self.model.load_state_dict(loaded.state_dict())
        self.model.to(self.device)
        self.model.eval()
        print("Model loaded successfully.")

    @torch.no_grad()
    def predict(self, src_ids: List[int]) -> Tuple[np.ndarray, int, float, float]:
        """
        单包推理

        Args:
            src_ids: token ID 列表 (长度 seq_length)

        Returns:
            (probabilities, predicted_class, preprocess_ms, inference_ms)
        """
        t0 = time.perf_counter()

        # Token IDs → Word2Vec embeddings
        token_tensor = torch.LongTensor([src_ids]).to(self.device)
        emb = self.embedding.lookup(token_tensor)  # [1, L, D]

        t1 = time.perf_counter()

        # Model forward
        probs, _ = self.model(emb)

        t2 = time.perf_counter()

        probs_np = probs.cpu().numpy()[0].astype(float)
        pred_class = int(np.argmax(probs_np))

        preprocess_ms = (t1 - t0) * 1000
        inference_ms = (t2 - t1) * 1000

        return probs_np, pred_class, preprocess_ms, inference_ms

    @torch.no_grad()
    def predict_batch(self, src_ids_list: List[List[int]],
                      pre_times: List[float] = None) -> Tuple[np.ndarray, np.ndarray, List[float], List[float]]:
        """
        批量推理：B 个包一次 forward

        Args:
            src_ids_list: list of token ID 列表, shape [B, L]
            pre_times: 各包的预处理开始时间 (perf_counter), 用于计算 per-packet 延迟

        Returns:
            (probs[B,4], preds[B], pre_ms[B], inf_ms[B])
        """
        t0 = time.perf_counter()

        # Word2Vec embedding lookup (batched)
        token_tensor = torch.LongTensor(src_ids_list).to(self.device)  # [B, L]
        emb = self.embedding.lookup(token_tensor)  # [B, L, D]

        t1 = time.perf_counter()

        # Model forward (batched)
        probs, _ = self.model(emb)

        t2 = time.perf_counter()

        probs_np = probs.cpu().numpy().astype(float)
        preds = np.argmax(probs_np, axis=1).astype(int)

        # Per-packet timing (均摊)
        B = len(src_ids_list)
        total_pre_ms = (t1 - t0) * 1000
        total_inf_ms = (t2 - t1) * 1000
        pre_ms = [round(total_pre_ms / B, 4)] * B
        inf_ms = [round(total_inf_ms / B, 4)] * B

        return probs_np, preds, pre_ms, inf_ms
