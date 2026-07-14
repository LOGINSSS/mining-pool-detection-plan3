#!/usr/bin/env python3
"""
Plan3 D7-D10: 全量策略后处理分析
读取 Docker 离线推理的逐包日志 → 流级策略重放 → T3/T4/T9

用法:
  python3 scripts/analyze_full_results.py \
      --packet_log_dir logs/packet_logs \
      --output_dir results_tables \
      --mining_class 0
"""
import sys, os, json, csv, argparse
import numpy as np
from collections import defaultdict

# ============================================================
# Strategy Check Functions (match alarm.py)
# ============================================================

def check_strategy_A(predictions, N, theta, mining_class):
    """策略 A: 最近 N 包中任一 p(mining) >= theta"""
    window = predictions[-N:] if len(predictions) >= N else predictions
    return any(p['probs'][mining_class] >= theta for p in window)

def check_strategy_B(predictions, N, mining_class):
    """策略 B: 最近 N 包中 mining 类超过半数"""
    if len(predictions) < N:
        return False
    window = predictions[-N:]
    mining_count = sum(1 for p in window if p['probs'][mining_class] >= 0.5)
    return mining_count > len(window) // 2

def check_strategy_C(predictions, N, theta, mining_class):
    """策略 C: 最近 N 包平均 p(mining) >= theta"""
    if len(predictions) < N:
        return False
    window = predictions[-N:]
    avg = np.mean([p['probs'][mining_class] for p in window])
    return avg >= theta

def check_alarm(predictions, strategy, N, theta, mining_class):
    """统一告警检查, 返回 (triggered, alarm_index)"""
    for i in range(len(predictions)):
        window = predictions[:i+1]
        triggered = False

        if strategy == 'A':
            triggered = check_strategy_A(window, N, theta, mining_class)
        elif strategy == 'B':
            triggered = check_strategy_B(window, N, mining_class)
        elif strategy == 'C':
            triggered = check_strategy_C(window, N, theta, mining_class)

        if triggered:
            return True, i

    return False, -1


# ============================================================
# Log Loading
# ============================================================

def load_packet_logs(log_dir):
    """加载所有重放日志, 按 PCAP 分组, 按 flow_id 分组"""
    pcap_data = {}  # pcap_key -> {label, pcap_name, flows: {flow_id: [packets]}}

    for fname in sorted(os.listdir(log_dir)):
        if not fname.endswith('.jsonl'):
            continue

        filepath = os.path.join(log_dir, fname)

        # Parse: label__pcap_name.jsonl
        stem = fname.replace('.jsonl', '')
        parts = stem.split('__', 1)
        label = parts[0] if len(parts) > 1 else 'unknown'
        pcap_name = parts[1] if len(parts) > 1 else stem

        flows = defaultdict(list)
        line_count = 0
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                    flows[d.get('flow_id', 'unknown')].append({
                        'probs': d.get('probs', [0, 0, 0, 0]),
                        'predicted_class': d.get('predicted_class', -1),
                        'timestamp': d.get('timestamp', 0),
                        'packet_len': d.get('packet_len', 0),
                        'packet_index': d.get('packet_index', 0),
                    })
                    line_count += 1
                except json.JSONDecodeError:
                    continue

        if flows:
            pcap_data[fname] = {
                'label': label,
                'pcap_name': pcap_name,
                'flows': dict(flows),
                'total_packets': line_count,
            }

    return pcap_data


# ============================================================
# Main Analysis
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="Plan3 D7-D10 Full Analysis")
    parser.add_argument("--packet_log_dir", type=str, required=True)
    parser.add_argument("--output_dir", type=str, required=True)
    parser.add_argument("--mining_class", type=int, default=0)
    args = parser.parse_args()

    mining_class = args.mining_class
    os.makedirs(args.output_dir, exist_ok=True)

    print("=" * 75)
    print("Plan3 D7-D10: 全量策略后处理分析")
    print(f"Mining class ID: {mining_class}")
    print("=" * 75)

    # ---- Load data ----
    print(f"\n[1/3] 加载推理日志: {args.packet_log_dir}")
    pcap_data = load_packet_logs(args.packet_log_dir)

    if not pcap_data:
        print("  ❌ 无日志数据!")
        sys.exit(1)

    mining_pcaps = {k: v for k, v in pcap_data.items() if v['label'] == 'mining'}
    benign_pcaps = {k: v for k, v in pcap_data.items() if v['label'] == 'benign'}

    total_mining_flows = sum(len(v['flows']) for v in mining_pcaps.values())
    total_benign_flows = sum(len(v['flows']) for v in benign_pcaps.values())
    total_mining_pkts = sum(v['total_packets'] for v in mining_pcaps.values())
    total_benign_pkts = sum(v['total_packets'] for v in benign_pcaps.values())

    print(f"  挖矿 PCAP: {len(mining_pcaps)} 个, {total_mining_flows} flows, {total_mining_pkts} pkts")
    print(f"  良性 PCAP: {len(benign_pcaps)} 个, {total_benign_flows} flows, {total_benign_pkts} pkts")

    # ---- Strategy space ----
    strategies = ['A', 'B', 'C']
    N_values = [1, 3, 5, 10, 20]
    theta_values = [0.5, 0.6, 0.7, 0.8, 0.9]

    total_combos = sum(
        len(theta_values) if s != 'B' else 1
        for s in strategies for _ in N_values
    )
    print(f"  策略组合: {total_combos} (A/B/C × N∈{{1,3,5,10,20}} × θ∈{{0.5..0.9}})")

    # ---- Run strategy evaluation ----
    print(f"\n[2/3] 策略评估 ({len(pcap_data)} PCAPs × {total_combos} combos)...")

    t3_rows = []
    t4_rows = []
    t9_rows = []
    combo_count = 0

    for pcap_key, data in sorted(pcap_data.items()):
        label = data['label']
        pcap_name = data['pcap_name']
        flows = data['flows']
        is_mining = (label == 'mining')

        for strategy in strategies:
            for N in N_values:
                theta_range = [0.0] if strategy == 'B' else theta_values
                for theta in theta_range:
                    combo_count += 1
                    tp = fp = tn = fn = 0
                    ttds, btds, alarm_pkts = [], [], []
                    flow_records = []

                    for flow_id, packets in flows.items():
                        # Sort by timestamp
                        packets_sorted = sorted(packets, key=lambda p: p['timestamp'])

                        alarmed, alarm_idx = check_alarm(
                            packets_sorted, strategy, N, theta, mining_class)

                        # Metrics
                        ttd_ms = -1.0
                        btd_bytes = -1
                        alarm_pkt_idx = -1
                        alarm_confidence = -1.0

                        if alarmed:
                            ttd_ms = (packets_sorted[alarm_idx]['timestamp']
                                      - packets_sorted[0]['timestamp']) * 1000
                            btd_bytes = sum(p['packet_len']
                                           for p in packets_sorted[:alarm_idx + 1])
                            alarm_pkt_idx = alarm_idx
                            if alarm_idx < len(packets_sorted):
                                alarm_confidence = packets_sorted[alarm_idx]['probs'][mining_class]

                        # Classification
                        if is_mining and alarmed:
                            tp += 1
                            ttds.append(ttd_ms)
                            btds.append(btd_bytes)
                            alarm_pkts.append(alarm_pkt_idx)
                        elif is_mining and not alarmed:
                            fn += 1
                        elif not is_mining and alarmed:
                            fp += 1
                        elif not is_mining and not alarmed:
                            tn += 1

                        # T9 flow record
                        t9_rows.append({
                            'pcap': pcap_name,
                            'label': label,
                            'strategy': strategy,
                            'N': N,
                            'theta': theta,
                            'flow_id': flow_id,
                            'num_packets': len(packets_sorted),
                            'alarmed': int(alarmed),
                            'alarm_packet': alarm_pkt_idx,
                            'ttd_ms': round(ttd_ms, 2),
                            'btd_bytes': btd_bytes,
                            'alarm_confidence': round(alarm_confidence, 4),
                        })

                    # Compute metrics
                    eps = 1e-9
                    precision = tp / (tp + fp + eps)
                    recall = tp / (tp + fn + eps)
                    f1 = 2 * precision * recall / (precision + recall + eps)
                    fpr = fp / (fp + tn + eps)
                    total_flows = tp + fp + tn + fn

                    if combo_count <= 10 or combo_count % 100 == 0:
                        status = "✅" if recall >= 0.9 and precision >= 0.9 else (
                            "⚠️" if recall >= 0.5 else "❌")
                        label_short = f"{strategy}_N{N}" + (f"_θ{theta}" if strategy != 'B' else "")
                        print(f"  [{combo_count}/{total_combos * len(pcap_data)}] "
                              f"{pcap_name[:30]:<30} {label_short:<12} "
                              f"P={precision:.3f} R={recall:.3f} F1={f1:.3f} "
                              f"TP={tp} FP={fp} {status}")

                    t3_rows.append({
                        'pcap': pcap_name,
                        'label': label,
                        'strategy': strategy,
                        'N': N,
                        'theta': theta,
                        'flows': total_flows,
                        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
                        'precision': round(precision, 4),
                        'recall': round(recall, 4),
                        'f1': round(f1, 4),
                        'fpr': round(fpr, 4),
                    })

                    t4_rows.append({
                        'pcap': pcap_name,
                        'label': label,
                        'strategy': strategy,
                        'N': N,
                        'theta': theta,
                        'detection_rate': round(recall, 4),
                        'false_positive_rate': round(fpr, 4),
                        'mean_ttd_ms': round(np.mean(ttds), 2) if ttds else -1.0,
                        'p50_ttd_ms': round(np.percentile(ttds, 50), 2) if ttds else -1.0,
                        'p95_ttd_ms': round(np.percentile(ttds, 95), 2) if ttds else -1.0,
                        'mean_btd_bytes': round(np.mean(btds), 2) if btds else -1.0,
                        'p50_btd_bytes': round(np.percentile(btds, 50), 2) if btds else -1.0,
                        'mean_alarm_packet': round(np.mean(alarm_pkts), 2) if alarm_pkts else -1.0,
                        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
                    })

    # ---- Save results ----
    print(f"\n[3/3] 保存结果")

    # T3: prefix_strategy
    if t3_rows:
        t3_path = os.path.join(args.output_dir, 'T3_prefix_strategy.csv')
        with open(t3_path, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=t3_rows[0].keys())
            w.writeheader()
            w.writerows(t3_rows)
        print(f"  ✅ T3_prefix_strategy.csv ({len(t3_rows)} rows)")

    # T4: detection_delay
    if t4_rows:
        t4_path = os.path.join(args.output_dir, 'T4_detection_delay.csv')
        with open(t4_path, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=t4_rows[0].keys())
            w.writeheader()
            w.writerows(t4_rows)
        print(f"  ✅ T4_detection_delay.csv ({len(t4_rows)} rows)")

    # T9: flow_alarm_log
    if t9_rows:
        t9_path = os.path.join(args.output_dir, 'T9_flow_alarm_log.csv')
        with open(t9_path, 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=t9_rows[0].keys())
            w.writeheader()
            w.writerows(t9_rows)
        print(f"  ✅ T9_flow_alarm_log.csv ({len(t9_rows)} rows)")

    # ---- D10: Aggregate Summary ----
    print(f"\n{'=' * 75}")
    print("D10: 聚合汇总分析 (所有 PCAP 合并)")
    print(f"{'=' * 75}")

    # Group by strategy+N+theta across all pcaps
    grouped = defaultdict(lambda: {'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0,
                                     'ttds': [], 'alarm_pkts': [], 'pcap_count': set()})
    for row in t4_rows:
        key = f"{row['strategy']}_N{row['N']}"
        if row['theta'] > 0 and row['strategy'] != 'B':
            key += f"_θ{row['theta']}"
        g = grouped[key]
        g['tp'] += row['tp']
        g['fp'] += row['fp']
        g['tn'] += row['tn']
        g['fn'] += row['fn']
        g['pcap_count'].add(row['pcap'])
        if row['p50_ttd_ms'] > 0:
            g['ttds'].append(row['p50_ttd_ms'])
        if row['mean_alarm_packet'] > 0:
            g['alarm_pkts'].append(row['mean_alarm_packet'])

    print(f"\n{'Strategy':<16} {'Precision':>8} {'Recall':>8} {'F1':>8} "
          f"{'FPR':>8} {'P50 TTD':>10} {'#PCAPs':>8} {'TP':>6} {'FP':>6} {'FN':>6}")
    print("-" * 90)

    best_key = None
    best_score = -1  # composite: F1 * 0.6 + recall * 0.4 (prioritize detection)

    for key in sorted(grouped.keys()):
        g = grouped[key]
        eps = 1e-9
        p = g['tp'] / (g['tp'] + g['fp'] + eps)
        r = g['tp'] / (g['tp'] + g['fn'] + eps)
        f1_val = 2 * p * r / (p + r + eps)
        fpr_val = g['fp'] / (g['fp'] + g['tn'] + eps)
        avg_ttd = np.mean(g['ttds']) if g['ttds'] else -1
        n_pcaps = len(g['pcap_count'])

        print(f"  {key:<14} {p:>8.4f} {r:>8.4f} {f1_val:>8.4f} "
              f"{fpr_val:>8.4f} {avg_ttd:>8.0f}ms {n_pcaps:>7} "
              f"{g['tp']:>6} {g['fp']:>6} {g['fn']:>6}")

        score = f1_val * 0.6 + r * 0.4
        if score > best_score:
            best_score = score
            best_key = key

    # ---- Recommendation ----
    print(f"\n{'=' * 75}")
    print("D10: 推荐策略")
    print(f"{'=' * 75}")

    if best_key:
        g = grouped[best_key]
        eps = 1e-9
        p = g['tp'] / (g['tp'] + g['fp'] + eps)
        r = g['tp'] / (g['tp'] + g['fn'] + eps)
        f1_val = 2 * p * r / (p + r + eps)
        avg_ttd = np.mean(g['ttds']) if g['ttds'] else -1
        avg_pkt = np.mean(g['alarm_pkts']) if g['alarm_pkts'] else -1

        print(f"  策略: {best_key}")
        print(f"  Precision: {p:.4f}  Recall: {r:.4f}  F1: {f1_val:.4f}")
        print(f"  FPR: {g['fp'] / (g['fp'] + g['tn'] + eps):.4f}")
        print(f"  P50 TTD: {avg_ttd:.0f}ms  Mean alarm packet: {avg_pkt:.1f}")
        print(f"  TP={g['tp']}  FP={g['fp']}  TN={g['tn']}  FN={g['fn']}")

    # Also find best by min TTD among ≥90% recall
    high_recall = [(k, g) for k, g in grouped.items()
                   if g['tp'] / (g['tp'] + g['fn'] + 1e-9) >= 0.9]
    if high_recall:
        best_ttd_key, best_ttd_g = min(
            high_recall,
            key=lambda x: np.mean(x[1]['ttds']) if x[1]['ttds'] else 999999
        )
        print(f"\n  最快检测 (Recall≥90%): {best_ttd_key}")
        print(f"  P50 TTD: {np.mean(best_ttd_g['ttds']):.0f}ms")

    print(f"\n✅ D7-D10 全量分析完成")
    print(f"   {len(mining_pcaps)} mining + {len(benign_pcaps)} benign PCAPs")
    print(f"   {total_mining_flows + total_benign_flows} flows analyzed")
    print(f"   {combo_count} strategy evaluations")


if __name__ == "__main__":
    main()
