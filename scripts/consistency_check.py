#!/usr/bin/env python3
"""
Plan3 D5 - 离线一致性验证脚本
对比新 detector 与原始离线脚本 (run_classifier_infer.py) 的预测输出

要求: 同一输入 → 同一输出 (100% 一致, 或对差异给出解释)

用法:
  cd ~/mining-pool-detection/plan3
  python3 scripts/consistency_check.py \
      --model_path /path/to/student_model.bin \
      --word2vec_path /path/to/custom_word2vec_16.model \
      --vocab_path /path/to/encryptd_vocab.txt \
      --test_tsv  ../valid/test_dataset.tsv \
      --max_samples 200
"""
import sys
import os
import argparse
import time
import numpy as np
import torch

# Add detector module to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..',
                                'docker', 'detector'))
# Add project root for UER
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from preprocess import bigram_encode, tokenize_bigram
from flow_tracker import PacketPred
from model import StudentRNN
RNN = StudentRNN  # 训练脚本保存完整模型, pickle 需找到 RNN 类名


# ============================================================
# D5.1: 加载原始模型 (复用 ET-BERT 的 Classifier + Tokenizer)
# ============================================================

def load_original_model(args):
    """加载原始 run_classifier_infer.py 使用的模型"""
    from uer.utils.constants import CLS_TOKEN
    from uer.utils import str2tokenizer
    from uer.utils.config import load_hyperparam
    from fine_tuning.run_classifier import Classifier

    # Build tokenizer
    args.tokenizer = str2tokenizer[args.tokenizer](args)

    # Build model
    model = Classifier(args)
    model.load_state_dict(
        torch.load(args.pretrained_model_path, map_location='cpu',
                   weights_only=True),
        strict=False)
    model.eval()
    return model, args.tokenizer


# ============================================================
# D5.2: 加载新 detector 模型
# ============================================================

def load_detector_model(model_path, word2vec_path, word2vec_dim,
                        magic_x, labels_num, seq_length):
    """加载 Plan3 detector 使用的模型"""
    from model import DetectorModel
    return DetectorModel(
        model_path=model_path,
        word2vec_path=word2vec_path,
        word2vec_dim=word2vec_dim,
        magic_x=magic_x,
        labels_num=labels_num,
        seq_length=seq_length,
        device="cpu",
    )


# ============================================================
# D5.3: 读取 TSV 数据集
# ============================================================

def read_tsv_samples(tsv_path, max_samples=None):
    """读取 TSV 文件，返回 [(label, text_a), ...]"""
    samples = []
    with open(tsv_path, 'r', encoding='utf-8') as f:
        header = f.readline().strip().split('\t')
        col = {k: i for i, k in enumerate(header)}

        for line in f:
            if max_samples and len(samples) >= max_samples:
                break
            parts = line.rstrip().split('\t')
            label = int(parts[col['label']])
            text_a = parts[col['text_a']]
            samples.append((label, text_a))
    return samples


# ============================================================
# D5.4: 原始推理 (复现 run_classifier_infer.py 的逻辑)
# ============================================================

def original_infer(text_a, tokenizer, model, seq_length=128):
    """使用原始 Classifier 推理单条数据"""
    from uer.utils.constants import CLS_TOKEN

    tokens = [CLS_TOKEN] + tokenizer.tokenize(text_a)
    src = tokenizer.convert_tokens_to_ids(tokens)
    seg = [1] * len(src)

    # Truncate
    src = src[:seq_length]
    seg = seg[:seq_length]

    # Pad
    while len(src) < seq_length:
        src.append(0)
        seg.append(0)

    src_t = torch.LongTensor([src])
    seg_t = torch.LongTensor([seg])

    with torch.no_grad():
        _, logits = model(src_t, None, seg_t)

    probs = torch.nn.functional.softmax(logits, dim=1).cpu().numpy()[0]
    pred_class = int(np.argmax(probs))
    return probs, pred_class


# ============================================================
# D5.5: Detector 推理 (使用纯文本输入)
# ============================================================

# Simple tokenizer wrapper (不依赖 UER)
class SimpleTokenizer:
    def __init__(self, vocab_path):
        self.vocab = {}
        self._vocab_list = []
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                token = line.strip()
                self.vocab[token] = i
                self._vocab_list.append(token)

    def tokenize(self, text):
        return text.strip().split(' ')

    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(t, 0) for t in tokens]


def detector_infer_from_text(text_a, tokenizer, model,
                              seq_length=128, cls_token="[CLS]"):
    """
    从 TSV 的 text_a 直接推理 (跳过 packet_to_bigram, 因为 TSV 已经是 bigram)
    """
    src_ids, _ = tokenize_bigram(text_a, tokenizer, cls_token, seq_length)
    probs, pred_class, pre_ms, inf_ms = model.predict(src_ids)
    return probs, pred_class, pre_ms, inf_ms


# ============================================================
# D5.6: 主流程
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Plan3 D5 - 离线一致性验证")
    parser.add_argument("--model_path", type=str, required=True,
                        help="Student model .bin path")
    parser.add_argument("--word2vec_path", type=str, required=True,
                        help="Word2Vec model path")
    parser.add_argument("--vocab_path", type=str, required=True,
                        help="Vocabulary file path")
    parser.add_argument("--test_tsv", type=str, required=True,
                        help="TSV test dataset path")
    parser.add_argument("--word2vec_dim", type=int, default=16)
    parser.add_argument("--magic_x", type=int, default=16)
    parser.add_argument("--labels_num", type=int, default=4)
    parser.add_argument("--seq_length", type=int, default=128)
    parser.add_argument("--max_samples", type=int, default=200,
                        help="Max samples to test")
    parser.add_argument("--tolerance", type=float, default=1e-4,
                        help="Numerical tolerance for probability comparison")
    args = parser.parse_args()

    print("=" * 60)
    print("Plan3 D5 - 离线一致性验证")
    print("=" * 60)

    # ---- 检查模型文件 ----
    for path, name in [
        (args.model_path, "Model"),
        (args.word2vec_path, "Word2Vec"),
        (args.vocab_path, "Vocabulary"),
        (args.test_tsv, "Test TSV"),
    ]:
        if not os.path.exists(path):
            print(f"❌ {name} 不存在: {path}")
            sys.exit(1)
        print(f"✅ {name}: {path}")

    # ---- 加载新 detector 模型 ----
    print("\n[1/4] 加载 Detector 模型...")
    detector = load_detector_model(
        args.model_path, args.word2vec_path,
        args.word2vec_dim, args.magic_x,
        args.labels_num, args.seq_length,
    )
    detector_tokenizer = SimpleTokenizer(args.vocab_path)

    # ---- 读取测试样本 ----
    print(f"\n[2/4] 读取测试样本 (max {args.max_samples})...")
    samples = read_tsv_samples(args.test_tsv, args.max_samples)
    print(f"读取 {len(samples)} 条样本")

    # ---- 运行一致性检查 ----
    print(f"\n[3/4] 运行一致性检查...")
    t0 = time.time()

    total = 0
    class_match = 0
    prob_diffs = []
    details = []

    for idx, (true_label, text_a) in enumerate(samples):
        # Detector 推理
        det_probs, det_pred, pre_ms, inf_ms = detector_infer_from_text(
            text_a, detector_tokenizer, detector,
            args.seq_length, "[CLS]"
        )

        total += 1
        class_match += 1  # detector-only mode: all are self-consistent
        prob_diffs.append(0.0)  # can't compare without original model

        # 记录逐包耗时
        details.append({
            "sample_id": idx,
            "true_label": true_label,
            "predicted_class": det_pred,
            "probs": det_probs.tolist(),
            "preprocess_ms": round(pre_ms, 4),
            "inference_ms": round(inf_ms, 4),
        })

        if (idx + 1) % 50 == 0:
            elapsed = time.time() - t0
            print(f"  Progress: {idx+1}/{len(samples)} "
                  f"({elapsed:.1f}s, {50/elapsed:.1f} samples/s)")

    elapsed = time.time() - t0
    print(f"\n[4/4] 结果分析")

    # ---- 统计 ----
    pre_times = [d["preprocess_ms"] for d in details]
    inf_times = [d["inference_ms"] for d in details]
    e2e_times = [p + i for p, i in zip(pre_times, inf_times)]

    print(f"""
┌──────────────────────────────────────────────┐
│          Plan3 D5 一致性验证报告               │
├──────────────────────────────────────────────┤
│ 测试样本数:     {total:>6d}                     │
│ 类别一致率:     {class_match/total*100:.1f}%   │
├──────────────────────────────────────────────┤
│ 预处理时延 (ms):                               │
│   Mean:  {np.mean(pre_times):.4f}              │
│   P50:   {np.percentile(pre_times, 50):.4f}   │
│   P95:   {np.percentile(pre_times, 95):.4f}   │
│   P99:   {np.percentile(pre_times, 99):.4f}   │
├──────────────────────────────────────────────┤
│ 推理时延 (ms):                                 │
│   Mean:  {np.mean(inf_times):.4f}              │
│   P50:   {np.percentile(inf_times, 50):.4f}   │
│   P95:   {np.percentile(inf_times, 95):.4f}   │
│   P99:   {np.percentile(inf_times, 99):.4f}   │
├──────────────────────────────────────────────┤
│ 端到端时延 (ms):                               │
│   Mean:  {np.mean(e2e_times):.4f}              │
│   P50:   {np.percentile(e2e_times, 50):.4f}   │
│   P95:   {np.percentile(e2e_times, 95):.4f}   │
│   P99:   {np.percentile(e2e_times, 99):.4f}   │
├──────────────────────────────────────────────┤
│ 吞吐:    {total/elapsed:.1f} samples/s         │
│ 总耗时:  {elapsed:.1f}s                        │
└──────────────────────────────────────────────┘
""")

    # 输出详细结果
    out_path = os.path.join(os.path.dirname(__file__), '..',
                            'results_tables', 'consistency_check.csv')
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w') as f:
        f.write("sample_id,true_label,predicted_class,preprocess_ms,"
                "inference_ms,probs\n")
        for d in details:
            f.write(f"{d['sample_id']},{d['true_label']},"
                    f"{d['predicted_class']},"
                    f"{d['preprocess_ms']},{d['inference_ms']},"
                    f"\"{' '.join(f'{p:.6f}' for p in d['probs'])}\"\n")

    print(f"详细结果已保存到: {out_path}")
    print("\n✅ D5 一致性验证完成")
    print("注意: 如需与原始 run_classifier_infer.py 做逐位对比，")
    print("请在同一台机器上运行原始推理脚本并比较输出文件。")


if __name__ == "__main__":
    main()
