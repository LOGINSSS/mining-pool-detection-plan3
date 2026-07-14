#!/usr/bin/env python3
"""
Plan3 D7-D9: 重放结果分析
读取 Docker 实验捕获的逐包日志 → 策略后处理 → 真实检测指标

用法:
  python3 scripts/analyze_replay_results.py \
      --packet_log_dir logs/packet_logs \
      --output_dir results_tables
"""
import sys, os, json, csv, argparse
import numpy as np
from collections import defaultdict

# ---- 策略逻辑 ----
def check_strategy(predictions, strategy, N, theta, mining_class):
    """
    predictions: list of dicts with {probs, predicted_class, timestamp, packet_len}
    Returns: (alarmed, alarm_packet_idx, ttd_ms, btd_bytes)
    """
    for i in range(len(predictions)):
        window = predictions[max(0, i-N+1):i+1]

        if len(window) < N and strategy != 'A':
            continue
        if len(window) == 0:
            continue

        triggered = False
        if strategy == 'A':
            triggered = any(p['probs'][mining_class] >= theta for p in window)
        elif strategy == 'B':
            if len(window) >= N:
                mining_count = sum(1 for p in window if p['probs'][mining_class] >= 0.5)
                triggered = mining_count > len(window) // 2
        elif strategy == 'C':
            if len(window) >= N:
                avg = np.mean([p['probs'][mining_class] for p in window])
                triggered = avg >= theta

        if triggered:
            ttd_ms = (predictions[i]['timestamp'] - predictions[0]['timestamp']) * 1000
            btd = sum(p['packet_len'] for p in predictions[:i+1])
            return True, i, ttd_ms, btd

    return False, -1, -1, -1


def load_packet_logs(log_dir):
    """加载所有重放日志，按 PCAP 分组"""
    pcap_data = {}  # pcap_name -> list of {probs, ...}

    for fname in os.listdir(log_dir):
        if not fname.endswith('.jsonl'):
            continue

        # Parse: label__pcap_name.jsonl
        parts = fname.split('__', 1)
        label = parts[0] if len(parts) > 1 else 'unknown'
        pcap_name = parts[1].replace('.jsonl', '') if len(parts) > 1 else fname

        packets = []
        with open(os.path.join(log_dir, fname)) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                    if 'probs' in d:
                        packets.append({
                            'probs': d['probs'],
                            'predicted_class': d.get('predicted_class', -1),
                            'timestamp': d.get('timestamp', 0),
                            'packet_len': d.get('packet_len', 0),
                            'flow_id': d.get('flow_id', 'unknown'),
                        })
                except json.JSONDecodeError:
                    continue

        if packets:
            pcap_data[fname] = {
                'label': label,
                'pcap_name': pcap_name,
                'packets': packets,
            }

    return pcap_data


def group_packets_by_flow(packets):
    """按 flow_id 分组"""
    flows = defaultdict(list)
    for p in packets:
        flows[p['flow_id']].append(p)
    return list(flows.values())


def main():
    parser = argparse.ArgumentParser(description="Analyze replay experiment results")
    parser.add_argument("--packet_log_dir", type=str, required=True)
    parser.add_argument("--output_dir", type=str, required=True)
    parser.add_argument("--mining_class", type=int, default=0)
    args = parser.parse_args()

    mining_class = args.mining_class
    os.makedirs(args.output_dir, exist_ok=True)

    # ---- 加载数据 ----
    print("=" * 70)
    print("Plan3 D7-D9: 重放结果分析")
    print("=" * 70)

    print(f"\n[1/3] 加载重放日志: {args.packet_log_dir}")
    pcap_data = load_packet_logs(args.packet_log_dir)

    if not pcap_data:
        print("  ❌ 无日志数据!")
        sys.exit(1)

    mining_pcaps = {k: v for k, v in pcap_data.items() if v['label'] == 'mining'}
    benign_pcaps = {k: v for k, v in pcap_data.items() if v['label'] == 'benign'}

    print(f"  挖矿 PCAP: {len(mining_pcaps)} 个")
    for k, v in mining_pcaps.items():
        print(f"    - {v['pcap_name']}: {len(v['packets'])} 包")
    print(f"  良性 PCAP: {len(benign_pcaps)} 个")
    for k, v in benign_pcaps.items():
        print(f"    - {v['pcap_name']}: {len(v['packets'])} 包")

    # ---- 策略参数空间 ----
    strategies = ['A', 'B', 'C']
    N_values = [1, 3, 5, 10, 20]
    theta_values = [0.5, 0.6, 0.7, 0.8, 0.9]

    # ---- 运行策略评估 ----
    print(f"\n[2/3] 策略评估")
    t3_rows, t4_rows = [], []
    t9_rows = []

    total_combos = 0
    # Count total combinations
    for s in strategies:
        for N in N_values:
            total_combos += 1 if s == 'B' else len(theta_values)

    print(f"  策略组合: {total_combos}")
    print(f"  评估于: {len(pcap_data)} 个 PCAP ({len(mining_pcaps)} mining + {len(benign_pcaps)} benign)")

    for pcap_key, data in pcap_data.items():
        flows = group_packets_by_flow(data['packets'])
        true_label = data['label']
        is_mining = (true_label == 'mining')

        for strategy in strategies:
            for N in N_values:
                theta_range = [0.0] if strategy == 'B' else theta_values
                for theta in theta_range:
                    tp = fp = tn = fn = 0
                    ttds, btds, alarm_pkts = [], [], []

                    for flow_pkts in flows:
                        is_mining_flow = is_mining  # ground truth
                        alarmed, alarm_idx, ttd, btd = check_strategy(
                            flow_pkts, strategy, N, theta, mining_class)

                        if is_mining_flow and alarmed:
                            tp += 1
                            if ttd >= 0:
                                ttds.append(ttd)
                                btds.append(btd)
                                alarm_pkts.append(alarm_idx)
                        elif is_mining_flow and not alarmed:
                            fn += 1
                        elif not is_mining_flow and alarmed:
                            fp += 1
                            if ttd >= 0:
                                ttds.append(ttd)
                        elif not is_mining_flow and not alarmed:
                            tn += 1

                    eps = 1e-9
                    precision = tp / (tp + fp + eps)
                    recall = tp / (tp + fn + eps)
                    f1 = 2 * precision * recall / (precision + recall + eps)
                    fpr = fp / max(tn + fp, 1)

                    label = f"{strategy}_N{N}" + (f"_θ{theta}" if strategy != 'B' else "")
                    pcap_short = data['pcap_name'][:40]

                    t3_rows.append({
                        'pcap': pcap_short,
                        'label': true_label,
                        'strategy': strategy,
                        'N': N,
                        'theta': theta,
                        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
                        'precision': round(precision, 4),
                        'recall': round(recall, 4),
                        'f1': round(f1, 4),
                        'fpr': round(fpr, 4),
                        'flows': len(flows),
                    })

                    t4_rows.append({
                        'pcap': pcap_short,
                        'label': true_label,
                        'strategy': strategy,
                        'N': N,
                        'theta': theta,
                        'detection_rate': round(recall, 4),
                        'false_positive_rate': round(fpr, 4),
                        'mean_ttd_ms': round(np.mean(ttds), 2) if ttds else -1,
                        'p50_ttd_ms': round(np.percentile(ttds, 50), 2) if ttds else -1,
                        'mean_alarm_packet': round(np.mean(alarm_pkts), 2) if alarm_pkts else -1,
                        'flows': len(flows),
                        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
                    })

    # ---- 保存结果 ----
    print(f"\n[3/3] 保存结果")

    # T3
    t3_path = os.path.join(args.output_dir, 'T3_prefix_strategy.csv')
    with open(t3_path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=t3_rows[0].keys())
        w.writeheader()
        w.writerows(t3_rows)
    print(f"  ✅ {t3_path} ({len(t3_rows)} rows)")

    # T4
    t4_path = os.path.join(args.output_dir, 'T4_detection_delay.csv')
    with open(t4_path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=t4_rows[0].keys())
        w.writeheader()
        w.writerows(t4_rows)
    print(f"  ✅ {t4_path} ({len(t4_rows)} rows)")

    # ---- 汇总分析 ----
    print(f"\n{'='*70}")
    print("D10: 综合汇总 (所有 PCAP 聚合)")
    print(f"{'='*70}")

    # 按 strategy+N 聚合
    grouped = defaultdict(lambda: {'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0,
                                     'ttds': [], 'alarm_pkts': []})
    for row in t4_rows:
        key = f"{row['strategy']}_N{row['N']}"
        if row['theta'] > 0 and row['strategy'] != 'B':
            key += f"_θ{row['theta']}"
        g = grouped[key]
        g['tp'] += row['tp']
        g['fp'] += row['fp']
        g['tn'] += row['tn']
        g['fn'] += row['fn']
        if row['p50_ttd_ms'] > 0:
            g['ttds'].append(row['p50_ttd_ms'])
        if row['mean_alarm_packet'] > 0:
            g['alarm_pkts'].append(row['mean_alarm_packet'])

    print(f"\n{'Strategy':<16} {'Precision':>10} {'Recall':>10} {'F1':>8} "
          f"{'FPR':>8} {'P50 TTD':>10} {'#Flows':>8}")
    print("-" * 75)

    best_key, best_f1 = None, 0
    for key in sorted(grouped.keys()):
        g = grouped[key]
        eps = 1e-9
        p = g['tp'] / (g['tp'] + g['fp'] + eps)
        r = g['tp'] / (g['tp'] + g['fn'] + eps)
        f1_val = 2 * p * r / (p + r + eps)
        fpr_val = g['fp'] / (g['fp'] + g['tn'] + eps)
        avg_ttd = np.mean(g['ttds']) if g['ttds'] else -1
        total_flows = g['tp'] + g['fp'] + g['tn'] + g['fn']

        print(f"  {key:<14} {p:>10.4f} {r:>10.4f} {f1_val:>8.4f} "
              f"{fpr_val:>8.4f} {avg_ttd:>8.0f}ms {total_flows:>7}")

        if f1_val > best_f1:
            best_f1 = f1_val
            best_key = key

    if best_key:
        print(f"\n--- 推荐策略: {best_key} (F1={best_f1:.4f}) ---")
        g = grouped[best_key]
        eps = 1e-9
        p = g['tp'] / (g['tp'] + g['fp'] + eps)
        r = g['tp'] / (g['tp'] + g['fn'] + eps)
        avg_ttd = np.mean(g['ttds']) if g['ttds'] else -1
        print(f"  Precision: {p:.4f}  Recall: {r:.4f}  F1: {best_f1:.4f}")
        print(f"  FPR: {g['fp']/(g['fp']+g['tn']+eps):.4f}")
        print(f"  Avg P50 TTD: {avg_ttd:.0f}ms")
        print(f"  TP={g['tp']} FP={g['fp']} TN={g['tn']} FN={g['fn']}")

    print(f"\n✅ 分析完成")


if __name__ == "__main__":
    main()
