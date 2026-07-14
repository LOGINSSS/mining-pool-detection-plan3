#!/usr/bin/env python3
"""
D7-D10 参数网格实验脚本
- 对 mining + benign PCAP 跑离线检测，保存原始预测
- 模拟不同 (Strategy, N, θ) 组合，计算告警指标
- 输出 CSV 表格供分析
"""
import sys, os, json, time, yaml
import numpy as np
from collections import defaultdict

# === Config ===
DETECTOR_SCRIPT = "/app/main.py"
DETECTOR_CONFIG = "/app/configs/detector_config.yaml"

# 选取 PCAP: 适合实验的 (不用全部，挑不同大小/不同流的)
MINING_PCAPS = [
    "/app/pcaps/mining/ETC2.pcap",
    "/app/pcaps/mining/miner_submit.pcap",
    "/app/pcaps/mining/xmr2_1.pcap",
    "/app/pcaps/mining/xmr2_2.pcap",
]

BENIGN_PCAPS = [
    "/app/pcaps/benign/aim_chat_3a.pcap",
    "/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/email1a.pcap",
    "/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/email2a.pcap",
    "/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/facebook_chat_4a.pcap",
    "/app/pcaps/benign/ISCX/NonVPN-PCAPs-01/facebook_audio1a.pcap",
]

MINING_CLASSES = [1, 2, 3]  # 与 alarm.py 一致
OUTPUT_DIR = "/app/logs/param_grid"
RESULT_CSV = "/app/logs/param_grid_results.csv"

os.makedirs(OUTPUT_DIR, exist_ok=True)

def get_mining_prob(probs):
    return sum(probs[c] for c in MINING_CLASSES)

def check_alarm_sim(prob_list, strategy, N, theta):
    """
    模拟告警逻辑，从概率列表判断。
    prob_list: list of (mining_prob, is_after_first_N_packets)
    """
    if len(prob_list) < 1:
        return False, -1, 0.0

    # 取最近 N 个
    recent = prob_list[-N:] if len(prob_list) >= N else prob_list
    mining_probs = [p for p in recent]

    if strategy == 'A':
        # 任一包 mining_prob >= theta
        for i, mp in enumerate(mining_probs):
            if mp >= theta:
                return True, len(prob_list) - len(mining_probs) + i, mp
        return False, -1, 0.0

    elif strategy == 'B':
        # 多数投票: > 半数预测 mining (prob >= 0.5 表示判定为 mining)
        if len(mining_probs) < N:
            return False, -1, 0.0
        votes = sum(1 for mp in mining_probs if mp >= 0.5)  # 用固定 0.5 判断单包类别
        if votes > len(mining_probs) // 2:
            return True, len(prob_list) - len(mining_probs) + mining_probs.index(
                max(mining_probs)), max(mining_probs)
        return False, -1, 0.0

    elif strategy == 'C':
        # 平均置信度 >= theta
        if len(mining_probs) < N:
            return False, -1, 0.0
        avg = np.mean(mining_probs)
        if avg >= theta:
            return True, len(prob_list) - len(mining_probs), avg
        return False, -1, 0.0


def run_detection(pcap_path, label, output_name):
    """Run detector offline on one PCAP, save predictions"""
    import subprocess
    pred_file = os.path.join(OUTPUT_DIR, f"{output_name}_packets.jsonl")
    flow_file = os.path.join(OUTPUT_DIR, f"{output_name}_flows.jsonl")

    # Redirect logs to per-pcap files
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    cmd = [
        "python3", DETECTOR_SCRIPT,
        "--mode", "offline",
        "--pcap", pcap_path,
        "--config", DETECTOR_CONFIG,
    ]

    print(f"  Running: {' '.join(cmd)}")
    t0 = time.time()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        elapsed = time.time() - t0
        print(f"  Done in {elapsed:.1f}s, returncode={result.returncode}")
        if result.stderr:
            print(f"  stderr: {result.stderr[:300]}")
    except subprocess.TimeoutExpired:
        print(f"  TIMEOUT after 300s")
        return None

    # Copy logs
    import shutil
    packet_src = "/app/logs/packet_log.jsonl"
    flow_src = "/app/logs/flow_log.jsonl"
    if os.path.exists(packet_src):
        shutil.copy(packet_src, pred_file)
    if os.path.exists(flow_src):
        shutil.copy(flow_src, flow_file)

    # Clean for next run
    for f in [packet_src, flow_src, "/app/logs/system_log.jsonl"]:
        if os.path.exists(f):
            os.remove(f)

    return {"packet_file": pred_file, "flow_file": flow_file, "elapsed": elapsed,
            "label": label, "pcap": pcap_path}


def load_predictions(pred_file, flow_file):
    """Load raw predictions from log files"""
    packets = []
    flows = []
    if os.path.exists(pred_file):
        with open(pred_file) as f:
            for line in f:
                if line.strip():
                    packets.append(json.loads(line))
    if os.path.exists(flow_file):
        with open(flow_file) as f:
            for line in f:
                if line.strip():
                    flows.append(json.loads(line))
    return packets, flows


def evaluate_params(all_flow_data, strategy, N, theta):
    """
    For all flows (across all pcaps), simulate alarm with given params.
    all_flow_data: list of dicts with flow info
    """
    tp = fp = tn = fn = 0
    ttd_list = []  # Time to detection (ms)
    btd_list = []  # Bytes to detection

    for flow_info in all_flow_data:
        is_mining = flow_info["is_mining"]  # ground truth
        prob_seq = flow_info["prob_seq"]    # list of mining_probs per packet
        pkt_lens = flow_info["pkt_lens"]    # list of packet lengths
        timestamps = flow_info["timestamps"]
        first_seen = flow_info["first_seen"]

        alarmed, alarm_idx, confidence = check_alarm_sim(prob_seq, strategy, N, theta)

        if is_mining and alarmed:
            tp += 1
            ttd_ms = (timestamps[alarm_idx] - first_seen) * 1000
            ttd_list.append(ttd_ms)
            btd_bytes = sum(pkt_lens[:alarm_idx + 1])
            btd_list.append(btd_bytes)
        elif is_mining and not alarmed:
            fn += 1
        elif not is_mining and alarmed:
            fp += 1
        elif not is_mining and not alarmed:
            tn += 1

    eps = 1e-9
    precision = tp / (tp + fp + eps)
    recall = tp / (tp + fn + eps)
    f1 = 2 * precision * recall / (precision + recall + eps)

    return {
        "strategy": strategy, "N": N, "theta": theta,
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1": round(f1, 4),
        "FPR_per_1000": round(fp / max(tn + fp, 1) * 1000, 2),
        "Mean_TTD_ms": round(np.mean(ttd_list), 2) if ttd_list else -1,
        "P50_TTD_ms": round(np.percentile(ttd_list, 50), 2) if ttd_list else -1,
        "P95_TTD_ms": round(np.percentile(ttd_list, 95), 2) if ttd_list else -1,
        "Mean_BTD_bytes": round(np.mean(btd_list), 2) if btd_list else -1,
    }


def main():
    print("=" * 60)
    print("D7-D10 Parameter Grid Experiment")
    print("=" * 60)

    # Phase 1: Run all detections
    print("\n[Phase 1] Running detections on all PCAPs...\n")
    all_results = {}

    for pcap in MINING_PCAPS:
        name = os.path.basename(pcap).replace('.pcap', '').replace('.pcapng', '')
        print(f"[MINING] {name}")
        result = run_detection(pcap, "mining", f"mining_{name}")
        if result:
            all_results[f"mining_{name}"] = result

    for pcap in BENIGN_PCAPS:
        name = os.path.basename(pcap).replace('.pcap', '').replace('.pcapng', '')
        print(f"[BENIGN] {name}")
        result = run_detection(pcap, "benign", f"benign_{name}")
        if result:
            all_results[f"benign_{name}"] = result

    # Phase 2: Consolidate flow data
    print(f"\n[Phase 2] Consolidating flow data from {len(all_results)} PCAPs...")
    all_flow_data = []

    for key, result in all_results.items():
        packets, flows = load_predictions(result["packet_file"], result["flow_file"])
        is_mining = (result["label"] == "mining")

        # Group packets by flow_id
        flow_packets = defaultdict(list)
        for pkt in packets:
            flow_packets[pkt["flow_id"]].append(pkt)

        # Sort by timestamp
        for fid in flow_packets:
            flow_packets[fid].sort(key=lambda x: x["timestamp"])

        for fid, pkt_list in flow_packets.items():
            mining_probs = [get_mining_prob(p["probs"]) for p in pkt_list]
            pkt_lens = [p["packet_len"] for p in pkt_list]
            timestamps = [p["timestamp"] for p in pkt_list]
            first_seen = timestamps[0] if timestamps else 0

            all_flow_data.append({
                "flow_id": fid,
                "pcap_key": key,
                "is_mining": is_mining,
                "prob_seq": mining_probs,
                "pkt_lens": pkt_lens,
                "timestamps": timestamps,
                "first_seen": first_seen,
                "num_packets": len(pkt_list),
            })

    total_flows = len(all_flow_data)
    mining_flows = sum(1 for f in all_flow_data if f["is_mining"])
    benign_flows = total_flows - mining_flows
    print(f"  Total flows: {total_flows} (mining={mining_flows}, benign={benign_flows})")

    # Phase 3: Grid search
    print(f"\n[Phase 3] Grid search over parameters...")

    strategies = ['A', 'B', 'C']
    N_values = [1, 3, 5, 10, 20]
    theta_values = [0.3, 0.5, 0.7, 0.9]

    results = []
    total_combos = len(strategies) * len(N_values) * len(theta_values)
    count = 0

    for strategy in strategies:
        for N in N_values:
            for theta in theta_values:
                count += 1
                metrics = evaluate_params(all_flow_data, strategy, N, theta)
                results.append(metrics)
                print(f"  [{count}/{total_combos}] S={strategy} N={N} θ={theta:.1f}  "
                      f"F1={metrics['F1']:.4f}  "
                      f"FP={metrics['FP']}/{benign_flows} "
                      f"FN={metrics['FN']}/{mining_flows}")

    # Phase 4: Save CSV
    print(f"\n[Phase 4] Saving results to {RESULT_CSV}")
    import csv
    fieldnames = [
        "strategy", "N", "theta",
        "TP", "FP", "TN", "FN",
        "Precision", "Recall", "F1", "FPR_per_1000",
        "Mean_TTD_ms", "P50_TTD_ms", "P95_TTD_ms", "Mean_BTD_bytes",
    ]
    with open(RESULT_CSV, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    # Also print top results
    print("\n" + "=" * 60)
    print("Top 10 by F1 score:")
    print("=" * 60)
    sorted_results = sorted(results, key=lambda x: (-x["F1"], x["FPR_per_1000"]))
    for i, r in enumerate(sorted_results[:10]):
        print(f"  #{i+1}: S={r['strategy']} N={r['N']} θ={r['theta']:.1f}  "
              f"F1={r['F1']:.4f}  P={r['Precision']:.4f}  R={r['Recall']:.4f}  "
              f"FPR/1K={r['FPR_per_1000']}  TTD={r['Mean_TTD_ms']}ms")

    print("\nDone!")


if __name__ == "__main__":
    main()
