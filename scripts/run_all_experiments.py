"""Plan3: D7-D13 一键实验 (清洗后 PCAP)
D7-D10: 参数网格 (4 mining + 2 代表性 benign)
D11:   1:10 混合比例
D12:   1:100 混合比例
D13:   1:200 混合比例 (近似 1:1000)
"""
import sys, os, time, json, csv, subprocess
import numpy as np
from collections import defaultdict

APP_DIR = '/app'
sys.path.insert(0, APP_DIR)

# ============================================================
# Config
# ============================================================
MINING_PCAPS = [
    '/app/pcaps/mining/miner_submit.pcap',
    '/app/pcaps/mining/ETC2.pcap',
    '/app/pcaps/mining/xmr2_1.pcap',
    '/app/pcaps/mining/xmr2_2.pcap',
]

# 清洗后: audio streaming (samsung_chrome 1.2GB 太大, 跳过)
BENIGN_PCAPS = [
    '/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/facebook_audio1a.pcap',
    '/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/facebook_audio2a.pcap',
]

MIXED_PCAPS = {
    'D11_1:10':   '/app/logs/d11_mixed_pcaps/d11_1to10.pcap',
    'D12_1:100':  '/app/logs/d11_mixed_pcaps/d12_1to100.pcap',
    'D13_1:200':  '/app/logs/d11_mixed_pcaps/d13_1to200.pcap',
}

DETECTOR_CONFIG = '/app/configs/detector_config.yaml'
MINING_CLASSES = [1, 2, 3]  # BTC, ETC, XMR


def get_mining_prob(probs):
    return sum(probs[c] for c in MINING_CLASSES)


def run_offline(pcap_path):
    """Run main.py --mode offline, return packet_log path and flow_log path"""
    # Clean old logs
    for f in ['/app/logs/packet_log.jsonl', '/app/logs/flow_log.jsonl', '/app/logs/system_log.jsonl']:
        if os.path.exists(f):
            os.remove(f)

    t0 = time.time()
    result = subprocess.run(
        ['python3', '/app/main.py', '--mode', 'offline', '--pcap', pcap_path,
         '--config', DETECTOR_CONFIG],
        capture_output=True, text=True, timeout=3600, cwd=APP_DIR)
    elapsed = time.time() - t0

    packet_log = '/app/logs/packet_log.jsonl'
    flow_log = '/app/logs/flow_log.jsonl'

    packets = []
    if os.path.exists(packet_log):
        with open(packet_log) as f:
            for line in f:
                if line.strip():
                    packets.append(json.loads(line))

    flows = []
    if os.path.exists(flow_log):
        with open(flow_log) as f:
            for line in f:
                if line.strip():
                    flows.append(json.loads(line))

    return packets, flows, elapsed


def analyze_grid(pcap_name, packets, flows, is_mining_label):
    """Analyze grid of strategy params for a single PCAP"""
    # Group packets by flow_id
    flow_pkts = defaultdict(list)
    for p in packets:
        flow_pkts[p['flow_id']].append(p)

    # Sort each flow by timestamp
    for fid in flow_pkts:
        flow_pkts[fid].sort(key=lambda x: x['timestamp'])

    # Each flow: compute mining prob sequence
    flow_seqs = []
    for fid, pkts in flow_pkts.items():
        prob_seq = [get_mining_prob(p['probs']) for p in pkts]
        timestamps = [p['timestamp'] for p in pkts]
        pkt_lens = [p['packet_len'] for p in pkts]
        flow_seqs.append({
            'flow_id': fid,
            'prob_seq': prob_seq,
            'timestamps': timestamps,
            'pkt_lens': pkt_lens,
            'num_pkts': len(pkts),
        })

    results = []
    strategies = ['A', 'B', 'C']
    N_values = [1, 3, 5, 10, 20]
    theta_values = [0.3, 0.5, 0.7, 0.9]

    for strategy in strategies:
        for N in N_values:
            theta_range = [0.5] if strategy == 'B' else theta_values
            for theta in theta_range:
                alarmed_count = 0
                ttds = []

                for fs in flow_seqs:
                    prob_seq = fs['prob_seq']
                    for i in range(len(prob_seq)):
                        window = prob_seq[max(0, i - N + 1):i + 1]
                        if len(window) < (N if strategy != 'A' else 1):
                            continue

                        triggered = False
                        if strategy == 'A':
                            triggered = any(p >= theta for p in window)
                        elif strategy == 'B':
                            if len(window) >= N:
                                votes = sum(1 for p in window if p >= 0.5)
                                triggered = votes > len(window) // 2
                        elif strategy == 'C':
                            if len(window) >= N:
                                triggered = np.mean(window) >= theta

                        if triggered:
                            alarmed_count += 1
                            ttd = (fs['timestamps'][i] - fs['timestamps'][0]) * 1000
                            ttds.append(ttd)
                            break

                dr = alarmed_count / max(len(flow_seqs), 1)
                results.append({
                    'pcap': pcap_name,
                    'strategy': strategy,
                    'N': N,
                    'theta': theta,
                    'flows': len(flow_seqs),
                    'alarmed': alarmed_count,
                    'detection_rate': round(dr, 4),
                    'mean_ttd_ms': round(np.mean(ttds), 2) if ttds else -1,
                    'p50_ttd_ms': round(np.percentile(ttds, 50), 2) if ttds else -1,
                    'is_mining': is_mining_label,
                })

    return results


def print_summary(results, title):
    """Print aggregated summary"""
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")

    # Aggregate by strategy+N+theta
    grouped = defaultdict(lambda: {'dr': [], 'alarmed': 0, 'flows': 0, 'ttds': []})
    for r in results:
        key = f"{r['strategy']}_N{r['N']}"
        if r['theta'] > 0 and r['strategy'] != 'B':
            key += f"_t{r['theta']}"
        g = grouped[key]
        g['dr'].append(r['detection_rate'])
        g['alarmed'] += r['alarmed']
        g['flows'] += r['flows']
        if r['p50_ttd_ms'] > 0:
            g['ttds'].append(r['p50_ttd_ms'])

    print(f"{'Strategy':<16} {'Avg DR':>8} {'Alarmed':>8} {'TotalFlows':>11} {'P50 TTD':>10}")
    print("-" * 58)
    for key in sorted(grouped.keys()):
        g = grouped[key]
        avg_dr = np.mean(g['dr'])
        avg_ttd = np.mean(g['ttds']) if g['ttds'] else -1
        print(f"  {key:<14} {avg_dr:>7.1%} {g['alarmed']:>8} {g['flows']:>11} {avg_ttd:>8.0f}ms")

    # Best
    best = max(grouped.items(), key=lambda kv: np.mean(kv[1]['dr']))
    g = best[1]
    print(f"\n  Best: {best[0]}  DR={np.mean(g['dr']):.1%}  TTD={np.mean(g['ttds']):.0f}ms")


# ============================================================
# Main
# ============================================================
def main():
    print("=" * 70)
    print("Plan3 D7-D13: 全量实验 (清洗后良性 PCAP)")
    print(f"Start: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

    all_results = []

    # ---- Phase 1: D7-D10 Grid Search ----
    print(f"\n{'#'*70}")
    print(f"# Phase 1: D7-D10 Parameter Grid (clean PCAPs)")
    print(f"{'#'*70}")

    all_pcaps = [(p, 'mining') for p in MINING_PCAPS] + [(p, 'benign') for p in BENIGN_PCAPS]

    for pcap_path, label in all_pcaps:
        pcap_name = os.path.basename(pcap_path)[:40]
        size_mb = os.path.getsize(pcap_path) / 1024 / 1024
        print(f"\n  [{label}] {pcap_name} ({size_mb:.1f}MB)...", end=' ', flush=True)

        try:
            packets, flows, elapsed = run_offline(pcap_path)
        except Exception as e:
            print(f"ERROR: {e}")
            continue

        print(f"{len(packets)} pkts, {len(flows)} flows ({elapsed:.0f}s)")

        grid_r = analyze_grid(pcap_name, packets, flows, label)
        all_results.extend(grid_r)

    print_summary(all_results, "D7-D10: Parameter Grid Results")

    # Save grid CSV
    csv_path = '/app/logs/d7_d10_clean_results.csv'
    with open(csv_path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=all_results[0].keys())
        w.writeheader()
        w.writerows(all_results)
    print(f"\n  Saved: {csv_path}")

    # ---- Phase 2: D11-D13 Mixed Ratios ----
    print(f"\n{'#'*70}")
    print(f"# Phase 2: D11-D13 Mixed Ratios")
    print(f"{'#'*70}")

    mixed_results = []
    for label, pcap_path in MIXED_PCAPS.items():
        size_mb = os.path.getsize(pcap_path) / 1024 / 1024
        print(f"\n  [{label}] ({size_mb:.1f}MB)...", end=' ', flush=True)

        try:
            packets, flows, elapsed = run_offline(pcap_path)
        except Exception as e:
            print(f"ERROR: {e}")
            continue

        # Analyze
        mining_protos = {138, 145}  # miner_submit protos
        mining_flows = [fl for fl in flows if fl['proto'] in mining_protos]
        benign_flows = [fl for fl in flows if fl['proto'] not in mining_protos]
        alarmed_mining = sum(1 for fl in mining_flows if fl.get('alarmed', False))
        alarmed_benign = sum(1 for fl in benign_flows if fl.get('alarmed', False))

        print(f"{len(packets)} pkts, {len(flows)} flows ({elapsed:.0f}s)")
        print(f"    Mining flows: {len(mining_flows)}, Alarmed: {alarmed_mining}/{len(mining_flows)}")
        print(f"    Benign flows: {len(benign_flows)}, Alarmed: {alarmed_benign}/{len(benign_flows)}")
        fp_rate = alarmed_benign / max(len(benign_flows), 1)
        print(f"    Mining DR: {alarmed_mining/max(len(mining_flows),1):.1%}, Benign FP: {fp_rate:.2%}")

        mixed_results.append({
            'experiment': label,
            'total_pkts': len(packets),
            'total_flows': len(flows),
            'mining_flows': len(mining_flows),
            'benign_flows': len(benign_flows),
            'alarmed_mining': alarmed_mining,
            'alarmed_benign': alarmed_benign,
            'mining_detection_rate': round(alarmed_mining / max(len(mining_flows), 1), 4),
            'benign_fp_rate': round(fp_rate, 4),
            'elapsed_s': round(elapsed, 0),
        })

    # Save mixed CSV
    csv2_path = '/app/logs/d11_d13_mixed_results.csv'
    with open(csv2_path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=mixed_results[0].keys())
        w.writeheader()
        w.writerows(mixed_results)

    # ---- Final Summary ----
    print(f"\n{'='*70}")
    print("FINAL RESULTS")
    print(f"{'='*70}")
    print(f"{'Experiment':<15} {'Pkts':>8} {'Flows':>7} {'M-Flows':>9} {'M-DR':>7} {'B-Flows':>9} {'B-FP':>7}")
    print("-" * 68)
    for r in mixed_results:
        print(f"  {r['experiment']:<13} {r['total_pkts']:>8} {r['total_flows']:>7} "
              f"{r['mining_flows']:>9} {r['mining_detection_rate']:>6.1%} "
              f"{r['benign_flows']:>9} {r['benign_fp_rate']:>6.2%}")

    print(f"\nDone! {time.strftime('%Y-%m-%d %H:%M:%S')}")


if __name__ == '__main__':
    main()
