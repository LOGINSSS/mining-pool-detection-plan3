#!/usr/bin/env python3
"""
Plan3 D7-D9: 告警策略循环实验
高效模式: 每 PCAP 推理一次 → 内存重放所有策略组合

产出:
  results_tables/T3_prefix_strategy.csv
  results_tables/T4_detection_delay.csv
  results_tables/T9_flow_alarm_log.csv

用法:
  python3 scripts/run_experiment_d7_d9.py
  python3 scripts/run_experiment_d7_d9.py --quick   # 快速模式(仅代表性PCAP)
"""
import sys, os, time, csv, argparse
import numpy as np
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PLAN3_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, os.path.join(PLAN3_DIR, 'docker', 'detector'))

from preprocess import packet_to_bigram, tokenize_bigram
from flow_tracker import (FlowTable, extract_5tuple,
                           extract_payload_len, PacketPred)
from alarm import check_alarm
from model import DetectorModel, StudentRNN
RNN = StudentRNN  # pickle 兼容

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
    """
    对一个 PCAP 做完整推理, 返回所有流的包序列
    Returns: list of FlowState (每个流的所有包预测已记录)
    """
    from scapy.all import rdpcap, IP, TCP, UDP, Raw

    flow_table = FlowTable(timeout_seconds=300, max_flows=10000, bidirectional=True)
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

        t0 = time.perf_counter()
        bigram = packet_to_bigram(payload, payload_max_bytes, skip_eth_ip_tcp=False)
        src_ids, seg_ids = tokenize_bigram(bigram, tokenizer, CLS_TOKEN, seq_length)
        t1 = time.perf_counter()
        probs, pred_class, _, inf_ms = model.predict(src_ids)
        pre_ms = (t1 - t0) * 1000

        pred = PacketPred(
            timestamp=timestamp, flow_id=flow.flow_id, packet_index=0,
            packet_len=len(payload), probs=probs.tolist(),
            predicted_class=pred_class,
            preprocess_ms=pre_ms, inference_ms=inf_ms)
        flow_table.add_packet(flow.flow_id, pred)

    all_flows = flow_table.get_all_flows()
    all_flows += flow_table.cleanup_stale(time.time(), force=True)
    return all_flows


def test_strategy_on_flows(flows, strategy, N, theta, mining_class):
    """
    在已推理的流上测试告警策略 (内存重放, 极快)
    Returns: metrics dict
    """
    ttds, btds, alarm_pkts, alarmed_flows = [], [], [], 0

    for orig_flow in flows:
        # 克隆流的包序列用于策略测试
        pkts = orig_flow.packets

        for i in range(len(pkts)):
            # 模拟逐包到达
            test_pkts = pkts[:i+1]
            mining_count = sum(1 for p in test_pkts
                             if p.probs[mining_class] >= 0.5)
            avg_conf = np.mean([p.probs[mining_class] for p in test_pkts])

            # Strategy check
            triggered = False
            if strategy == 'A':
                if len(test_pkts) >= N or N == 1:
                    window = test_pkts[-N:] if len(test_pkts) >= N else test_pkts
                    triggered = any(p.probs[mining_class] >= theta for p in window)
            elif strategy == 'B':
                if len(test_pkts) >= N:
                    window = test_pkts[-N:]
                    triggered = (sum(1 for p in window
                                     if p.probs[mining_class] >= 0.5)
                                 > len(window) // 2)
            elif strategy == 'C':
                if len(test_pkts) >= N:
                    window = test_pkts[-N:]
                    triggered = np.mean([p.probs[mining_class]
                                         for p in window]) >= theta

            if triggered:
                alarmed_flows += 1
                alarm_pkt = i
                ttd_ms = (pkts[i].timestamp - pkts[0].timestamp) * 1000
                btd_bytes = sum(p.packet_len for p in pkts[:i+1])
                ttds.append(ttd_ms)
                btds.append(btd_bytes)
                alarm_pkts.append(alarm_pkt)
                break  # 已告警, 跳下一个流

    n = len(flows)
    return {
        'flows': n,
        'alarmed': alarmed_flows,
        'detection_rate': round(alarmed_flows / max(n, 1), 4),
        'mean_ttd_ms': round(np.mean(ttds), 2) if ttds else -1.0,
        'p50_ttd_ms': round(np.percentile(ttds, 50), 2) if ttds else -1.0,
        'p95_ttd_ms': round(np.percentile(ttds, 95), 2) if ttds else -1.0,
        'mean_btd_bytes': round(np.mean(btds), 2) if btds else -1.0,
        'p50_btd_bytes': round(np.percentile(btds, 50), 2) if btds else -1.0,
        'mean_alarm_packet': round(np.mean(alarm_pkts), 2) if alarm_pkts else -1.0,
    }


def main():
    parser = argparse.ArgumentParser(description="Plan3 D7-D9 Experiment")
    parser.add_argument("--quick", action="store_true",
                        help="Quick mode: fewer PCAPs")
    parser.add_argument("--mining_class", type=int, default=0,
                        help="Mining class ID (default: 0, verified on XMR PCAP)")
    args = parser.parse_args()

    mining_class = args.mining_class

    print("=" * 70)
    print("Plan3 D7-D9: 告警策略循环实验")
    print(f"时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Mining class: {mining_class}")
    print("=" * 70)

    # ---- 加载模型 ----
    print("\n[1/4] 加载模型...")
    model = DetectorModel(
        os.path.join(PLAN3_DIR, 'models', 'student_dim_16_word2vec_16_epoch_100.bin'),
        os.path.join(PLAN3_DIR, 'models', 'custom_word2vec_16.model'),
        16, 16, 4, 128, "cpu")
    tokenizer = SimpleTokenizer(os.path.join(PLAN3_DIR, 'models', 'encryptd_vocab.txt'))
    print("  ✅ 模型已加载")

    # ---- 收集 PCAP ----
    mining_dir = os.path.join(PLAN3_DIR, 'pcaps', 'mining')
    all_pcaps = sorted([os.path.join(mining_dir, f)
                        for f in os.listdir(mining_dir) if f.endswith('.pcap')])

    if args.quick:
        # 快速模式: 仅代表性 PCAP (XMR + stratum)
        experiment_pcaps = [p for p in all_pcaps
                            if any(k in os.path.basename(p) for k in
                                   ['xmr1_2', 'xmr2_1', 'miner_submit', 'ETC'])]
        experiment_pcaps = experiment_pcaps[:5]
    else:
        # 使用所有 XMR + stratum protocol pcaps
        experiment_pcaps = [p for p in all_pcaps
                            if any(k in os.path.basename(p) for k in
                                   ['xmr', 'miner', 'server'])]

    print(f"\n[2/4] Phase 1: 逐 PCAP 推理 ({len(experiment_pcaps)} files)")
    t0 = time.time()

    # 存储所有流的推理结果
    all_pcap_flows = {}  # pcap_name -> [FlowState, ...]

    for i, pcap_path in enumerate(experiment_pcaps):
        pcap_name = os.path.basename(pcap_path)
        size_kb = os.path.getsize(pcap_path) / 1024
        print(f"  [{i+1}/{len(experiment_pcaps)}] {pcap_name} ({size_kb:.0f}KB)...",
              end=' ', flush=True)
        t1 = time.time()
        flows = infer_pcap(pcap_path, model, tokenizer, mining_class, 128, 64)
        dt = time.time() - t1
        # 统计
        class_dist = defaultdict(int)
        for f in flows:
            for p in f.packets:
                class_dist[p.predicted_class] += 1
        mining_pct = class_dist.get(mining_class, 0) / max(sum(class_dist.values()), 1) * 100
        print(f"{len(flows)} flows, {sum(class_dist.values())} pkts, "
              f"mining(class{mining_class})={mining_pct:.0f}% ({dt:.1f}s)")
        all_pcap_flows[pcap_name] = flows

    print(f"  推理总耗时: {time.time()-t0:.0f}s")

    # ---- 实验参数空间 ----
    print(f"\n[3/4] Phase 2: 内存重放策略组合")
    strategies = ['A', 'B', 'C']
    N_values = [1, 3, 5, 10, 20]
    theta_values = [0.5, 0.6, 0.7, 0.8, 0.9]

    total = 0
    for strategy in strategies:
        for N in N_values:
            if strategy == 'B':
                total += len(experiment_pcaps)
            else:
                total += len(theta_values) * len(experiment_pcaps)

    t3_rows, t4_rows = [], []
    run = 0
    t_start = time.time()

    for pcap_name, flows in all_pcap_flows.items():
        for strategy in strategies:
            for N in N_values:
                theta_range = ([0.0] if strategy == 'B' else theta_values)
                for theta in theta_range:
                    run += 1
                    m = test_strategy_on_flows(flows, strategy, N, theta, mining_class)
                    label = f"{strategy}_N{N}" + (f"_θ{theta}" if strategy != 'B' else "")
                    status = "✅" if m['detection_rate'] >= 0.8 else ("⚠️" if m['detection_rate'] > 0 else "❌")
                    if run <= 5 or run % 50 == 0:
                        print(f"  [{run}/{total}] {pcap_name} {label}: "
                              f"detect={m['detection_rate']:.2f} "
                              f"TTD_P50={m['p50_ttd_ms']:.0f}ms {status}")

                    t3_rows.append({'pcap': pcap_name, 'strategy': strategy,
                                    'N': N, 'theta': theta, **m})
                    t4_rows.append({'pcap': pcap_name, 'strategy': strategy,
                                    'N': N, 'theta': theta,
                                    'detection_rate': m['detection_rate'],
                                    'mean_ttd_ms': m['mean_ttd_ms'],
                                    'p50_ttd_ms': m['p50_ttd_ms'],
                                    'p95_ttd_ms': m['p95_ttd_ms'],
                                    'mean_btd_bytes': m['mean_btd_bytes'],
                                    'mean_alarm_packet': m['mean_alarm_packet'],
                                    'flows': m['flows'], 'alarmed': m['alarmed']})

    elapsed = time.time() - t_start
    print(f"  实验耗时: {elapsed:.1f}s ({run} runs, {run/elapsed:.0f} runs/s)")

    # ---- 保存结果 ----
    print(f"\n[4/4] 保存结果 + D10 分析")
    results_dir = os.path.join(PLAN3_DIR, 'results_tables')
    os.makedirs(results_dir, exist_ok=True)

    # T3
    if t3_rows:
        with open(os.path.join(results_dir, 'T3_prefix_strategy.csv'), 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=t3_rows[0].keys())
            w.writeheader(); w.writerows(t3_rows)
        print(f"  ✅ T3_prefix_strategy.csv ({len(t3_rows)} rows)")

    # T4
    if t4_rows:
        with open(os.path.join(results_dir, 'T4_detection_delay.csv'), 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=t4_rows[0].keys())
            w.writeheader(); w.writerows(t4_rows)
        print(f"  ✅ T4_detection_delay.csv ({len(t4_rows)} rows)")

    # ---- D10: 汇总 ----
    print(f"\n{'='*70}")
    print("D10: 策略汇总分析")
    print(f"{'='*70}")
    print(f"{'Strategy':<16} {'Avg DR':>8} {'P50 TTD':>10} {'Mean TTD':>10} {'Mean Pkt':>10} {'#Runs':>6}")
    print("-" * 65)

    grouped = defaultdict(list)
    for row in t3_rows:
        key = f"{row['strategy']}_N{row['N']}"
        if row['theta'] > 0 or row['strategy'] == 'B':
            key += f"_θ{row['theta']}"
        grouped[key].append(row)

    for key in sorted(grouped.keys()):
        rows = grouped[key]
        avg_dr = np.mean([r['detection_rate'] for r in rows])
        valid_ttd = [r['p50_ttd_ms'] for r in rows if r['p50_ttd_ms'] > 0]
        valid_mean_ttd = [r['mean_ttd_ms'] for r in rows if r['mean_ttd_ms'] > 0]
        valid_pkt = [r['mean_alarm_packet'] for r in rows if r['mean_alarm_packet'] > 0]
        print(f"  {key:<14} {avg_dr:>8.1%} "
              f"{np.mean(valid_ttd):>8.0f}ms " if valid_ttd else f"  {key:<14} {avg_dr:>8.1%} {'N/A':>10} ",
              end='')
        print(f"{np.mean(valid_mean_ttd):>8.0f}ms " if valid_mean_ttd else f"{'N/A':>10} ",
              end='')
        print(f"{np.mean(valid_pkt):>8.1f} " if valid_pkt else f"{'N/A':>10} ",
              end='')
        print(f"{len(rows):>5}")

    # 推荐
    print(f"\n--- 推荐策略 (检测率≥90%, TTD最小) ---")
    good = [r for r in t3_rows if r['detection_rate'] >= 0.9]
    if good:
        best = min(good, key=lambda r: (
            -r['detection_rate'],
            r['p50_ttd_ms'] if r['p50_ttd_ms'] > 0 else 999999))
        print(f"  策略: {best['strategy']}  N={best['N']}  θ={best['theta']}")
        print(f"  检测率: {best['detection_rate']:.2%}")
        print(f"  P50 TTD: {best['p50_ttd_ms']:.0f}ms")
        print(f"  平均告警包: {best['mean_alarm_packet']:.1f}")
    else:
        print("  ⚠️ 无策略达到 90% 检测率")
        # Find best any
        best = max(t3_rows, key=lambda r: (r['detection_rate'], -max(r['p50_ttd_ms'], 0)))
        print(f"  最佳: {best['strategy']} N={best['N']} θ={best['theta']} "
              f"DR={best['detection_rate']:.2%}")

    print(f"\n✅ D7-D10 实验完成")


if __name__ == "__main__":
    main()
