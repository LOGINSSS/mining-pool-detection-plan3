#!/usr/bin/env python3
"""
Plan3 D6 - 离线一致性验证
验证新 detector 预处理管线与原始 dataset_generation.py 输出一致

检查点:
  1. bigram 编码: old(dataset_generation) vs new(preprocess.py)
  2. tokenize:      相同文本 → 相同 token IDs
  3. 模型推理:      相同输入 → 相同输出
  4. 端到端:        PCAP → bigram → tokenize → predict

用法:
  cd plan3
  python3 scripts/verify_d6_consistency.py \
      --pcap ../valid/external_valid/ae.pcap \
      --model_path models/student_dim_16_word2vec_16_epoch_100.bin \
      --word2vec_path models/custom_word2vec_16.model \
      --vocab_path models/encryptd_vocab.txt
"""
import sys
import os
import argparse
import binascii
import numpy as np
import time

# ---- path setup ----
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'docker', 'detector'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from preprocess import bigram_encode as new_bigram_encode
from preprocess import cut as new_cut
from preprocess import tokenize_bigram
from model import StudentRNN
RNN = StudentRNN  # 兼容训练脚本 pickle 类名


# ============================================================
# 原始 bigram 编码 (从 dataset_generation.py 逐字复制)
# ============================================================

def old_cut(obj, sec):
    """原始 cut 函数"""
    result = [obj[i:i + sec] for i in range(0, len(obj), sec)]
    try:
        remanent_count = len(result[0]) % 4
    except Exception:
        remanent_count = 0
    if remanent_count != 0:
        result = [obj[i:i + sec + remanent_count]
                  for i in range(0, len(obj), sec + remanent_count)]
    return result


def old_bigram_generation(packet_datagram, packet_len=64):
    """原始 bigram_generation 函数"""
    result = ''
    generated_datagram = old_cut(packet_datagram, 1)
    token_count = 0
    for sub_string_index in range(len(generated_datagram)):
        if sub_string_index != (len(generated_datagram) - 1):
            token_count += 1
            if token_count > packet_len:
                break
            merge_word_bigram = (generated_datagram[sub_string_index] +
                                 generated_datagram[sub_string_index + 1])
            result += merge_word_bigram + ' '
    return result


# ============================================================
# SimpleTokenizer (same as consistency_check.py)
# ============================================================

class SimpleTokenizer:
    def __init__(self, vocab_path):
        self.vocab = {}
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i

    def tokenize(self, text):
        return text.strip().split(' ')

    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(t, 0) for t in tokens]


# ============================================================
# 主流程
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="Plan3 D6 - 离线一致性验证")
    parser.add_argument("--pcap", type=str, required=True,
                        help="PCAP file path")
    parser.add_argument("--model_path", type=str, required=True)
    parser.add_argument("--word2vec_path", type=str, required=True)
    parser.add_argument("--vocab_path", type=str, required=True)
    parser.add_argument("--word2vec_dim", type=int, default=16)
    parser.add_argument("--magic_x", type=int, default=16)
    parser.add_argument("--labels_num", type=int, default=4)
    parser.add_argument("--seq_length", type=int, default=128)
    parser.add_argument("--max_packets", type=int, default=50)
    args = parser.parse_args()

    print("=" * 60)
    print("Plan3 D6 - 离线一致性验证")
    print("=" * 60)

    # ---- Check files ----
    for path, name in [
        (args.pcap, "PCAP"),
        (args.model_path, "Model"),
        (args.word2vec_path, "Word2Vec"),
        (args.vocab_path, "Vocabulary"),
    ]:
        if not os.path.exists(path):
            print(f"❌ {name} 不存在: {path}")
            sys.exit(1)
        print(f"✅ {name}: {path}")

    # ---- Load model ----
    print("\n[1/5] 加载模型...")
    from model import DetectorModel, StudentRNN
    detector = DetectorModel(
        args.model_path, args.word2vec_path,
        args.word2vec_dim, args.magic_x,
        args.labels_num, args.seq_length, device="cpu",
    )
    tokenizer = SimpleTokenizer(args.vocab_path)
    cls_token = "[CLS]"

    # ---- Read PCAP ----
    print("\n[2/5] 读取 PCAP...")
    from scapy.all import rdpcap, IP, TCP, UDP, Raw

    packets = rdpcap(args.pcap)
    print(f"PCAP 包含 {len(packets)} 个包")

    # ---- Process packets ----
    print(f"\n[3/5] 逐包对比预处理 (最多 {args.max_packets} 个)...")

    results = {
        "total": 0,
        "bigram_match": 0,
        "bigram_mismatch": 0,
        "token_match": 0,
        "token_mismatch": 0,
        "prediction_details": [],
        "errors": [],
    }

    t0 = time.time()

    for pkt_idx, pkt in enumerate(packets):
        if results["total"] >= args.max_packets:
            break
        if not pkt.haslayer(IP):
            continue
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            continue

        ip_layer = pkt[IP]
        proto = "TCP" if pkt.haslayer(TCP) else "UDP"
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]

        # 提取 payload (IP 层之后)
        raw_bytes = bytes(transport.payload) if pkt.haslayer(Raw) else b""
        if len(raw_bytes) == 0:
            continue

        results["total"] += 1
        idx = results["total"]

        # ---- 检查点 1: bigram 编码一致性 ----
        # 新方法
        hex_str = binascii.hexlify(raw_bytes).decode()[:2 * 64]
        new_bigram = new_bigram_encode(hex_str)

        # 旧方法 (原始无 strip, 比较时统一 strip)
        old_bigram = old_bigram_generation(hex_str, packet_len=64).strip()

        bigram_ok = (new_bigram == old_bigram)
        if bigram_ok:
            results["bigram_match"] += 1
        else:
            results["bigram_mismatch"] += 1

        # ---- 检查点 2: tokenize 一致性 ----
        new_src, new_seg = tokenize_bigram(new_bigram, tokenizer, cls_token, args.seq_length)
        old_src, old_seg = tokenize_bigram(old_bigram, tokenizer, cls_token, args.seq_length)

        token_ok = (new_src == old_src)
        if token_ok:
            results["token_match"] += 1
        else:
            results["token_mismatch"] += 1

        # ---- 检查点 3: 模型推理 ----
        try:
            probs, pred, pre_ms, inf_ms = detector.predict(new_src)
            pcap_name = os.path.basename(args.pcap)
            results["prediction_details"].append({
                "pcap": pcap_name,
                "packet": idx,
                "proto": proto,
                "src_port": transport.sport,
                "dst_port": transport.dport,
                "payload_len": len(raw_bytes),
                "pred_class": pred,
                "probs": probs.tolist(),
                "pre_ms": round(pre_ms, 4),
                "inf_ms": round(inf_ms, 4),
            })
        except Exception as e:
            results["errors"].append(f"Packet {idx}: {e}")

        # Report mismatches immediately
        if not bigram_ok:
            min_len = min(len(new_bigram), len(old_bigram))
            diff_pos = next((i for i in range(min_len)
                            if new_bigram[i] != old_bigram[i]), min_len)
            print(f"\n❌ Packet {idx} bigram 不一致! "
                  f"First diff at pos {diff_pos}:")
            print(f"  NEW: ...{new_bigram[max(0,diff_pos-20):diff_pos+20]}...")
            print(f"  OLD: ...{old_bigram[max(0,diff_pos-20):diff_pos+20]}...")

        # Progress
        if idx % 10 == 0:
            print(f"  Progress: {idx} packets processed "
                  f"({results['bigram_match']} match, "
                  f"{results['bigram_mismatch']} mismatch)")

    elapsed = time.time() - t0

    # ---- 统计分析 ----
    print(f"\n[4/5] 统计分析 ({elapsed:.1f}s)")

    pre_times = [d["pre_ms"] for d in results["prediction_details"]]
    inf_times = [d["inf_ms"] for d in results["prediction_details"]]
    e2e_times = [p + i for p, i in zip(pre_times, inf_times)]
    pred_classes = [d["pred_class"] for d in results["prediction_details"]]

    n = results["total"]
    bigram_rate = results["bigram_match"] / n * 100 if n else 0
    token_rate = results["token_match"] / n * 100 if n else 0

    print(f"""
┌─────────────────────────────────────────────────────┐
│              Plan3 D6 一致性验证报告                   │
├─────────────────────────────────────────────────────┤
│ 总包数 (含payload):     {n:>6d}                        │
│                                                       │
│ 检查点 1: bigram 编码                                  │
│   一致:    {results['bigram_match']:>6d}  ({bigram_rate:.1f}%)                    │
│   不一致:  {results['bigram_mismatch']:>6d}                        │
│                                                       │
│ 检查点 2: tokenize                                    │
│   一致:    {results['token_match']:>6d}  ({token_rate:.1f}%)                    │
│   不一致:  {results['token_mismatch']:>6d}                        │
│                                                       │
│ 检查点 3: 模型推理                                     │
│   成功:    {len(results['prediction_details']):>6d}                        │
│   错误:    {len(results['errors']):>6d}                        │
├─────────────────────────────────────────────────────┤
│ 预处理时延 (ms):                                      │
│   Mean:   {np.mean(pre_times):.4f}                    │
│   P50:    {np.percentile(pre_times, 50):.4f}         │
│   P95:    {np.percentile(pre_times, 95):.4f}         │
├─────────────────────────────────────────────────────┤
│ 推理时延 (ms):                                        │
│   Mean:   {np.mean(inf_times):.4f}                    │
│   P50:    {np.percentile(inf_times, 50):.4f}         │
│   P95:    {np.percentile(inf_times, 95):.4f}         │
├─────────────────────────────────────────────────────┤
│ 端到端时延 (ms):                                      │
│   Mean:   {np.mean(e2e_times):.4f}                    │
│   P50:    {np.percentile(e2e_times, 50):.4f}         │
│   P95:    {np.percentile(e2e_times, 95):.4f}         │
└─────────────────────────────────────────────────────┘
""")

    # ---- 类别分布 ----
    from collections import Counter
    class_dist = Counter(pred_classes)
    print("[5/5] 预测类别分布:")
    for cls_id in sorted(class_dist):
        print(f"  Class {cls_id}: {class_dist[cls_id]} ({class_dist[cls_id]/n*100:.1f}%)")

    # ---- 写入详细结果 (追加模式, 避免覆盖上一次运行) ----
    out_dir = os.path.join(os.path.dirname(__file__), '..', 'results_tables')
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, 'd6_consistency_check.csv')

    write_header = not os.path.exists(out_path)
    with open(out_path, 'a') as f:
        if write_header:
            f.write("pcap,packet,proto,src_port,dst_port,payload_len,"
                    "pred_class,pre_ms,inf_ms,probs\n")
        for d in results["prediction_details"]:
            f.write(f"{d['pcap']},{d['packet']},{d['proto']},"
                    f"{d['src_port']},{d['dst_port']},"
                    f"{d['payload_len']},{d['pred_class']},"
                    f"{d['pre_ms']},{d['inf_ms']},"
                    f"\"{' '.join(f'{p:.6f}' for p in d['probs'])}\"\n")

    print(f"\n详细结果: {out_path}")

    # ---- 判定 ----
    if bigram_rate == 100.0 and token_rate == 100.0:
        print("\n✅ D6 通过: 新旧预处理管线 100% 一致")
    else:
        print(f"\n❌ D6 失败: bigram={bigram_rate:.1f}% token={token_rate:.1f}%")

    if results["errors"]:
        print(f"⚠️  推理错误 ({len(results['errors'])}):")
        for e in results["errors"][:5]:
            print(f"  - {e}")


if __name__ == "__main__":
    main()
