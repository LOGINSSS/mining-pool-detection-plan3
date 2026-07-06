# -*- coding: utf-8 -*-
"""
Generate Teacher outputs (CLS + logits) for KD
分 batch 前向传播，避免 GPU OOM
"""
import argparse
import torch
import torch.nn as nn
from tqdm import tqdm
from uer.utils import *
from uer.utils.seed import set_seed
from uer.utils.constants import CLS_TOKEN
from uer.utils.config import load_hyperparam
from uer.opts import finetune_opts
from uer.encoders import *
from uer.layers import *

# --------------------------
# Count labels
# --------------------------
def count_labels_num(path):
    labels_set, columns = set(), {}
    with open(path, mode="r", encoding="utf-8") as f:
        for line_id, line in enumerate(f):
            if line_id == 0:
                for i, column_name in enumerate(line.strip().split("\t")):
                    columns[column_name] = i
                continue
            line = line.strip().split("\t")
            label = int(line[columns["label"]])
            labels_set.add(label)
    return len(labels_set)

# --------------------------
# Dataset loader
# --------------------------
def read_dataset(args, path):
    data = []
    with open(path, encoding="utf-8") as f:
        header = f.readline().strip().split("\t")
        col = {k: i for i, k in enumerate(header)}

        for line in f:
            p = line.rstrip().split("\t")
            label = int(p[col["label"]])
            text = p[col["text_a"]]

            tokens = [CLS_TOKEN] + args.tokenizer.tokenize(text)
            src = args.tokenizer.convert_tokens_to_ids(tokens)
            seg = [1] * len(src)

            src = src[:args.seq_length]
            seg = seg[:args.seq_length]

            while len(src) < args.seq_length:
                src.append(0)
                seg.append(0)

            data.append((src, seg, label))
    return data

def batch_loader(batch_size, *tensors):
    n = len(tensors[0])
    for i in range(0, n, batch_size):
        yield [torch.LongTensor(t[i:i+batch_size]) for t in tensors]

# --------------------------
# Teacher model wrapper
# --------------------------
class TeacherETBERT(nn.Module):
    def __init__(self, args):
        super().__init__()
        self.embedding = str2embedding[args.embedding](args, len(args.tokenizer.vocab))
        self.encoder = str2encoder[args.encoder](args)
        self.output_layer_1 = nn.Linear(args.hidden_size, args.hidden_size)
        self.output_layer_2 = nn.Linear(args.hidden_size, args.labels_num)

    def forward(self, src, seg):
        emb = self.embedding(src, seg)
        out = self.encoder(emb, seg)
        cls_vec = out[:, 0, :]  # CLS向量
        logits = self.output_layer_2(torch.tanh(self.output_layer_1(cls_vec)))
        return cls_vec, logits

# --------------------------
# Main
# --------------------------
def main():
    parser = argparse.ArgumentParser()
    finetune_opts(parser)

    parser.add_argument("--pretrained_model_path", type=str, required=True)
    parser.add_argument("--train_path", type=str, required=True)
    parser.add_argument("--seq_length", type=int, default=128)
    parser.add_argument("--batch_size", type=int, default=16)
    parser.add_argument("--vocab_path", type=str, required=True)
    parser.add_argument("--embedding", type=str, default="bert")
    parser.add_argument("--encoder", type=str, default="transformer")
    args = parser.parse_args()
    args = load_hyperparam(args)
    set_seed(args.seed)
    args.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    args.tokenizer = str2tokenizer[args.embedding](args)
    args.labels_num = count_labels_num(args.train_path)

    print("读取训练集...")
    dataset = read_dataset(args, args.train_path)
    src_tensor = [x[0] for x in dataset]
    seg_tensor = [x[1] for x in dataset]

    teacher = TeacherETBERT(args).to(args.device)
    print("加载 Teacher 权重...")
    teacher.load_state_dict(torch.load(args.pretrained_model_path, map_location=args.device))
    teacher.eval()

    print("开始生成 Teacher 输出 (CLS + logits)...")
    teacher_outputs = {"cls": [], "logits": []}

    with torch.no_grad():
        for s_batch, seg_batch in tqdm(batch_loader(args.batch_size, src_tensor, seg_tensor)):
            s_batch = s_batch.to(args.device)
            seg_batch = seg_batch.to(args.device)
            cls_vec, logits = teacher(s_batch, seg_batch)
            teacher_outputs["cls"].append(cls_vec.cpu())
            teacher_outputs["logits"].append(logits.cpu())

    teacher_outputs["cls"] = torch.cat(teacher_outputs["cls"], dim=0)
    teacher_outputs["logits"] = torch.cat(teacher_outputs["logits"], dim=0)

    torch.save(teacher_outputs, "teacher_outputs.pt")
    print("✅ Teacher 输出保存完成: teacher_outputs.pt")

if __name__ == "__main__":
    main()
