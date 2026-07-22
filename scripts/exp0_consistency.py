#!/usr/bin/env python3
"""
exp0: 离线 vs 在线一致性验证
同一 PCAP 分别离线推理和 LIVE 重放，逐包对比预测结果

用法:
  python3 scripts/exp0_consistency.py --pcap pcaps/mining/miner_submit.pcap
"""
import json, sys, argparse
from _common import *


def main(pcap_path: str, pps: int = 200):
    pcap_full = (P / "pcaps" / pcap_path).resolve()
    if not pcap_full.exists():
        print(f"[ERROR] PCAP not found: {pcap_full}")
        return

    print(f"\n{'='*60}")
    print(f"Experiment 0: Offline vs Live Consistency")
    print(f"  PCAP: {pcap_path}")
    print(f"{'='*60}")

    # [1/3] 离线推理
    print("\n[1/3] Offline mode...")
    detector_down()
    det = detector_up("A", 1, 0.5, mode="offline", pcap=f"/app/pcaps/{pcap_path}")
    try:
        det.wait(timeout=600)
    except subprocess.TimeoutExpired:
        det.kill()
    offline_log = LOGS / "packet_log.jsonl"
    if not offline_log.exists():
        print("[ERROR] Offline produced no packet_log.jsonl")
        return
    offline_packets = [json.loads(l) for l in open(str(offline_log)).readlines() if l.strip()]
    print(f"  Offline: {len(offline_packets)} packets")

    # [2/3] 在线重放
    print("\n[2/3] Live replay mode...")
    detector_down()
    det = detector_up("A", 1, 0.5, mode="live")
    stdout, stderr, elapsed = replay_live(pcap_path, pps=pps)
    wait_and_shutdown(det)

    live_log = LOGS / "packet_log.jsonl"
    if not live_log.exists():
        print("[ERROR] Live produced no packet_log.jsonl")
        return
    live_packets = [json.loads(l) for l in open(str(live_log)).readlines() if l.strip()]
    print(f"  Live:    {len(live_packets)} packets")

    # [3/3] 逐包对比
    print("\n[3/3] Comparing...")
    off_map = {(p["flow_id"], p["packet_index"]): p for p in offline_packets}
    live_map = {(p["flow_id"], p["packet_index"]): p for p in live_packets}

    same = 0; diff = 0; missing = 0
    for key in off_map:
        if key in live_map:
            if off_map[key]["predicted_class"] == live_map[key]["predicted_class"]:
                same += 1
            else:
                diff += 1
        else:
            missing += 1

    total_off = len(offline_packets)
    total_live = len(live_packets)
    consistency = same / total_off * 100 if total_off > 0 else 0

    print(f"\n  offline={total_off}  live={total_live}")
    print(f"  same={same}  diff={diff}  missing_in_live={missing}")
    print(f"  consistency: {consistency:.1f}%")
    print(f"  {'PASS' if diff == 0 else 'FAIL'}: predictions identical for all matched packets")

    save_csv(RESULTS / "T0_consistency.csv", [{
        "pcap": pcap_path,
        "offline_packets": total_off,
        "live_packets": total_live,
        "matched_same": same,
        "matched_diff": diff,
        "missing_in_live": missing,
        "consistency_pct": round(consistency, 1),
    }], ["pcap", "offline_packets", "live_packets", "matched_same",
         "matched_diff", "missing_in_live", "consistency_pct"])

    return {"offline": total_off, "live": total_live, "same": same, "diff": diff}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp0: 离线 vs 在线一致性")
    p.add_argument("--pcap", required=True, help="PCAP 文件路径")
    p.add_argument("--pps", type=int, default=200)
    args = p.parse_args()
    main(args.pcap, args.pps)
