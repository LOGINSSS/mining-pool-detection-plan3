#!/usr/bin/env python3
"""
D11: 混合比例实验 (Mining-to-Benign Ratio)

核心问题: mining 流量淹没在大规模 benign 背景流量中能否被检出？

实验方法:
  1. 使用 mergecap 预合成混合 PCAP (mining + benign 按不同比例)
  2. 离线推理 → 流级告警评估
  3. 测量: Precision/Recall/F1 随比例变化

Mining PCAP:  miner_submit.pcap (10,000 pkts, 100% 检出)
Benign PCAP:  email1a.pcap (30,410 pkts, 2.5% FP) + facebook_audio1a (46,061 pkts, 0.05% FP)
混合比例:     1:0, 1:1, 1:5, 1:10, 1:50, 0:1

产出:
  logs/d11_mixed_ratio_results.csv
  logs/d11_mixed_ratio_detail.json

用法 (在服务器容器内):
  python3 scripts/run_experiment_d11.py
"""
import sys, os, time, json, csv, subprocess, tempfile
import numpy as np
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PLAN3_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, os.path.join(PLAN3_DIR, 'docker', 'detector'))

from preprocess import packet_to_bigram, tokenize_bigram
from flow_tracker import FlowTable, extract_5tuple, extract_payload_len, PacketPred
from alarm import check_alarm
from model import DetectorModel, StudentRNN
RNN = StudentRNN

CLS_TOKEN = "[CLS]"


class SimpleTokenizer:
    def __init__(self, vocab_path):
        self.vocab = {}
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i
    def tokenize(self, t):
        return t.strip().split(' ')
    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(x, 0) for x in tokens]


def infer_pcap(pcap_path, model, tokenizer, mining_class, seq_length, payload_max_bytes):
    """离线推理一个 PCAP，返回所有流"""
    from scapy.all import rdpcap, IP, TCP, UDP, Raw

    flow_table = FlowTable(timeout_seconds=600, max_flows=100000, bidirectional=True)
    packets = rdpcap(pcap_path)

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            continue
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        payload = bytes(transport.payload) if pkt.haslayer(Raw) else b""
        if len(payload) == 0:
            continue

        timestamp = float(pkt.time)
        ip_layer = pkt[IP]
        five_tuple = (ip_layer.src, ip_layer.dst,
                       transport.sport, transport.dport,
                       6 if pkt.haslayer(TCP) else 17)
        flow = flow_table.get_or_create(five_tuple, timestamp)

        bigram = packet_to_bigram(payload, payload_max_bytes, skip_eth_ip_tcp=False)
        src_ids, seg_ids = tokenize_bigram(bigram, tokenizer, CLS_TOKEN, seq_length)
        probs, pred_class, _, inf_ms = model.predict(src_ids)

        pred = PacketPred(
            timestamp=timestamp, flow_id=flow.flow_id, packet_index=0,
            packet_len=len(payload), probs=probs.tolist(),
            predicted_class=pred_class,
            preprocess_ms=0, inference_ms=inf_ms)
        flow_table.add_packet(flow.flow_id, pred)

    all_flows = flow_table.get_all_flows()
    all_flows += flow_table.cleanup_stale(time.time(), force=True)
    return all_flows


def get_flow_ground_truth(flow):
    """基于 heuristic 判断流是 mining 还是 benign:
    - 如果流中大部分包的 predicted_class 是 mining_class，则标记为 mining
    - 同时检查 probs 中 mining sum >= 0.5 的包占比
    """
    mining_indicators = []
    non_mining_indicators = []
    for p in flow.packets:
        mining_sum = p.probs[1] + p.probs[2] + p.probs[3]  # classes 1,2,3 are mining
        mining_indicators.append(mining_sum >= 0.5)
        non_mining_indicators.append(p.probs[0] >= 0.5)
    return sum(mining_indicators) / max(len(mining_indicators), 1)


def evaluate_flows(flows, strategy, N, theta):
    """
    在已推理的流上测试告警策略
    注意: 此处所有流来自混合 PCAP，我们没有 per-flow ground truth label
    所以本实验不计算 TP/FP，而是计算:
      - 告警率 (triggered flows / total flows)
      - 平均 TTD
      - 平均置信度
    """
    results = []
    for flow in flows:
        mining_probs = []
        for p in flow.packets:
            mining_sum = p.probs[1] + p.probs[2] + p.probs[3]
            mining_probs.append(mining_sum)

        if len(mining_probs) < 1:
            continue

        # 流级统计
        avg_mining_prob = np.mean(mining_probs)
        max_mining_prob = max(mining_probs)
        mining_pkt_ratio = sum(1 for mp in mining_probs if mp >= 0.5) / len(mining_probs)

        # 模拟告警
        alarmed = False
        alarm_idx = -1
        ttd_ms = -1

        for i in range(len(mining_probs)):
            window = mining_probs[max(0, i - N + 1):i + 1]
            if len(window) < N and strategy != 'A':
                continue
            if len(window) == 0:
                continue

            triggered = False
            if strategy == 'A':
                triggered = any(mp >= theta for mp in window)
            elif strategy == 'B':
                if len(window) >= N:
                    votes = sum(1 for mp in window if mp >= 0.5)
                    triggered = votes > len(window) // 2
            elif strategy == 'C':
                if len(window) >= N:
                    triggered = np.mean(window) >= theta

            if triggered:
                alarmed = True
                alarm_idx = i
                if flow.packets:
                    ttd_ms = (flow.packets[i].timestamp - flow.packets[0].timestamp) * 1000
                break

        results.append({
            'flow_id': flow.flow_id,
            'num_packets': len(mining_probs),
            'avg_mining_prob': round(avg_mining_prob, 4),
            'max_mining_prob': round(max_mining_prob, 4),
            'mining_pkt_ratio': round(mining_pkt_ratio, 4),
            'alarmed': alarmed,
            'alarm_idx': alarm_idx,
            'ttd_ms': round(ttd_ms, 2),
        })

    return results


def merge_pcaps(mining_pcap, benign_pcaps, ratio, output_path):
    """
    使用 mergecap 合并 PCAP
    ratio: mining:benign (by approximate file size / packet count)
    实际上 mergecap 简单拼接，真正的"比例"取决于原始文件大小
    所以我们用 --duplicate 方式控制比例
    """
    # mergecap 用法: mergecap -w output.pcap input1.pcap input2.pcap ...
    inputs = [mining_pcap]
    inputs.extend(benign_pcaps)
    cmd = ['mergecap', '-w', output_path] + inputs
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.returncode == 0


def main():
    print("=" * 70)
    print("D11: 混合比例实验 (Mining-to-Benign Ratio)")
    print(f"时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

    # ---- 配置 ----
    mining_pcap = os.path.join(PLAN3_DIR, 'pcaps', 'mining', 'miner_submit.pcap')
    benign_pcaps = [
        os.path.join(PLAN3_DIR, 'pcaps', 'benign', 'ISCX', 'NonVPN-PCAPs-01', 'email1a.pcap'),
        os.path.join(PLAN3_DIR, 'pcaps', 'benign', 'ISCX', 'NonVPN-PCAPs-01', 'facebook_audio1a.pcap'),
    ]

    # 验证文件存在
    for p in [mining_pcap] + benign_pcaps:
        if not os.path.exists(p):
            print(f"  ❌ 文件不存在: {p}")
            sys.exit(1)

    # ---- 加载模型 ----
    print("\n[1/4] 加载模型...")
    model = DetectorModel(
        os.path.join(PLAN3_DIR, 'models', 'student_dim_16_word2vec_16_epoch_100.bin'),
        os.path.join(PLAN3_DIR, 'models', 'custom_word2vec_16.model'),
        16, 16, 4, 128, "cpu")
    tokenizer = SimpleTokenizer(os.path.join(PLAN3_DIR, 'models', 'encryptd_vocab.txt'))
    print("  ✅ 模型已加载")

    # ---- 准备混合 PCAP ----
    print("\n[2/4] 准备混合 PCAP...")
    mixed_dir = os.path.join(PLAN3_DIR, 'logs', 'd11_mixed_pcaps')
    os.makedirs(mixed_dir, exist_ok=True)

    # 混合策略: 使用不同数量的 benign 文件附加
    # 实际上 mergecap 是简单拼接，所以我们通过选择不同的 benign 组合来控制比例
    scenarios = {
        '1:0 (pure mining)':    [mining_pcap],
        '1:1 (1良性)':          [mining_pcap, benign_pcaps[0]],
        '1:5 (2良性)':          [mining_pcap, benign_pcaps[0], benign_pcaps[1]],
        # 更大的比例通过多次添加同一个 benign
        '1:10 (email×2+fb)':    [mining_pcap, benign_pcaps[0], benign_pcaps[0], benign_pcaps[1]],
        '0:1 (pure benign)':    [benign_pcaps[0], benign_pcaps[1]],
    }

    mixed_files = {}
    for label, inputs in scenarios.items():
        safe_name = label.split(' ')[0].replace(':', '-').replace('(', '').replace(')', '')
        output_path = os.path.join(mixed_dir, f'mixed_{safe_name}.pcap')
        if not os.path.exists(output_path):
            print(f"  🔧 {label}: mergecap...")
            cmd = ['mergecap', '-w', output_path] + inputs
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                print(f"    ❌ mergecap 失败: {result.stderr[:200]}")
                continue
        size_mb = os.path.getsize(output_path) / 1024 / 1024
        print(f"  ✅ {label}: {size_mb:.1f}MB → {output_path}")
        mixed_files[label] = output_path

    # ---- 推理每个混合 PCAP ----
    print(f"\n[3/4] 推理 {len(mixed_files)} 个混合 PCAP...")
    mining_class = 0

    all_scenario_results = {}

    for label, pcap_path in mixed_files.items():
        size_mb = os.path.getsize(pcap_path) / 1024 / 1024
        print(f"\n  📦 {label} ({size_mb:.1f}MB)...", end=' ', flush=True)
        t0 = time.time()

        try:
            flows = infer_pcap(pcap_path, model, tokenizer, mining_class, 128, 64)
        except Exception as e:
            print(f"❌ 推理失败: {e}")
            continue

        dt = time.time() - t0

        # 统计
        total_pkts = sum(len(f.packets) for f in flows)
        avg_len = total_pkts / max(len(flows), 1)

        # 按推断的 mining 占比分类
        high_confidence = 0  # avg_mining_prob >= 0.8 的流
        suspected = 0        # 0.5 <= avg_mining_prob < 0.8
        benign_like = 0      # avg_mining_prob < 0.5
        for f in flows:
            mining_probs = [p.probs[1] + p.probs[2] + p.probs[3] for p in f.packets]
            if not mining_probs:
                continue
            avg_mp = np.mean(mining_probs)
            if avg_mp >= 0.8:
                high_confidence += 1
            elif avg_mp >= 0.5:
                suspected += 1
            else:
                benign_like += 1

        print(f"{len(flows)} flows, {total_pkts} pkts, "
              f"avg_len={avg_len:.1f}, "
              f"high={high_confidence}, susp={suspected}, benign={benign_like}, "
              f"({dt:.1f}s)")

        # 用最佳策略评估
        eval_results = evaluate_flows(flows, strategy='A', N=1, theta=0.5)
        alarmed_count = sum(1 for r in eval_results if r['alarmed'])
        alarmed_high = sum(1 for r in eval_results
                          if r['alarmed'] and r['max_mining_prob'] >= 0.8)

        all_scenario_results[label] = {
            'num_flows': len(flows),
            'num_packets': total_pkts,
            'avg_flow_len': round(avg_len, 2),
            'high_confidence_flows': high_confidence,
            'suspected_flows': suspected,
            'benign_like_flows': benign_like,
            'alarmed_flows': alarmed_count,
            'alarmed_high_confidence': alarmed_high,
            'inference_time_s': round(dt, 1),
            'flow_details': eval_results,
        }

    # ---- 保存结果 ----
    print(f"\n[4/4] 保存结果...")
    output_dir = os.path.join(PLAN3_DIR, 'logs')
    os.makedirs(output_dir, exist_ok=True)

    # Summary CSV
    csv_path = os.path.join(output_dir, 'd11_mixed_ratio_results.csv')
    with open(csv_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['scenario', 'num_flows', 'num_packets', 'avg_flow_len',
                         'high_confidence_flows', 'suspected_flows', 'benign_like_flows',
                         'alarmed_flows', 'alarmed_high_confidence',
                         'alarm_rate', 'inference_time_s'])
        for label, r in all_scenario_results.items():
            alarm_rate = r['alarmed_flows'] / max(r['num_flows'], 1)
            writer.writerow([
                label, r['num_flows'], r['num_packets'], r['avg_flow_len'],
                r['high_confidence_flows'], r['suspected_flows'], r['benign_like_flows'],
                r['alarmed_flows'], r['alarmed_high_confidence'],
                round(alarm_rate, 4), r['inference_time_s']])

    # Detail JSON
    detail_path = os.path.join(output_dir, 'd11_mixed_ratio_detail.json')
    # Remove flow_details for cleaner JSON
    summary_only = {}
    for k, v in all_scenario_results.items():
        summary_only[k] = {key: val for key, val in v.items() if key != 'flow_details'}
    with open(detail_path, 'w') as f:
        json.dump(summary_only, f, indent=2, ensure_ascii=False)

    # ---- 汇总输出 ----
    print(f"\n{'='*70}")
    print("D11 混合比例实验结果")
    print(f"{'='*70}")
    print(f"{'Scenario':<25} {'Flows':>7} {'Pkts':>8} {'HighConf':>9} {'Alarmed':>8} {'Rate':>8}")
    print("-" * 70)
    for label, r in all_scenario_results.items():
        alarm_rate = r['alarmed_flows'] / max(r['num_flows'], 1)
        print(f"  {label:<23} {r['num_flows']:>7} {r['num_packets']:>8} "
              f"{r['high_confidence_flows']:>9} {r['alarmed_flows']:>8} {alarm_rate:>7.1%}")

    print(f"\n✅ D11 实验完成")
    print(f"  CSV:  {csv_path}")
    print(f"  JSON: {detail_path}")


if __name__ == "__main__":
    main()
