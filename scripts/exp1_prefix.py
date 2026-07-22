#!/usr/bin/env python3
"""
exp1: 前N包 × 策略交叉实验
离线推理 → 比较策略 A/B/C 在不同 N 值下的检测效果

用法:
  python3 scripts/exp1_prefix.py --strategies A,B --N-values 1,3,5
"""
import csv, sys, argparse
from _common import *
from typing import List

DEFAULT_STRATEGIES = ["A", "B", "C"]
DEFAULT_N_VALUES = [1, 3, 5, 10, 20]
DEFAULT_THETA = 0.5


def main(strategies: List[str] = None, N_values: List[int] = None,
         theta: float = DEFAULT_THETA):
    if strategies is None:
        strategies = DEFAULT_STRATEGIES
    if N_values is None:
        N_values = DEFAULT_N_VALUES

    manifest = read_manifest()
    mining_pcaps = [r for r in manifest if r["category"] == "mining"]

    if not mining_pcaps:
        print("[ERROR] No truncated mining PCAPs found. Run prep_pcaps.py first.")
        return

    print(f"\n{'='*60}")
    print(f"Experiment 1: Prefix Strategy Comparison")
    print(f"  Strategies: {strategies}")
    print(f"  N values:   {N_values}")
    print(f"  Theta:      {theta}")
    print(f"  PCAPs:      {len(mining_pcaps)}")
    print(f"{'='*60}")

    t3_path = RESULTS / "T3_prefix_strategy.csv"
    t4_path = RESULTS / "T4_detection_delay.csv"
    t3_fields = ["strategy", "N", "theta", "pcap", "subtype", "n_flows",
                 "tp", "fp", "fn", "tn", "precision", "recall", "f1"]
    t4_fields = ["strategy", "N", "theta", "pcap",
                 "mean_ttd", "p50_ttd", "p95_ttd", "mean_btd", "p50_btd"]

    done = set()
    if t3_path.exists():
        with open(t3_path) as f:
            for row in csv.DictReader(f):
                done.add((row["strategy"], row["N"], row["pcap"]))
        print(f"  Resume: {len(done)} combinations already done, will skip")

    for pcap_info in mining_pcaps:
        pcap_rel = f"truncated/mining/{pcap_info['filename']}"
        mining_flows = pcap_info["flows"]

        for strat in strategies:
            for n_val in N_values:
                key = (strat, str(n_val), pcap_info["filename"])
                if key in done:
                    continue

                print(f"\n  [{strat}/N={n_val}] {pcap_info['filename']} "
                      f"({mining_flows} flows, {pcap_info['packets']} pkts)")

                detector_down()
                det = detector_up(strat, n_val, theta, mode="offline",
                                  pcap=f"/app/pcaps/{pcap_rel}")
                try:
                    det.wait(timeout=600)
                except subprocess.TimeoutExpired:
                    det.kill()

                flows = parse_flow_log()
                m = compute_metrics(flows, mining_expected=mining_flows)

                save_csv(t3_path, [{
                    "strategy": strat, "N": n_val, "theta": theta,
                    "pcap": pcap_info["filename"], "subtype": "mining",
                    "n_flows": m["total_flows"],
                    "tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "tn": m["tn"],
                    "precision": m["precision"], "recall": m["recall"],
                    "f1": m["f1"],
                }], t3_fields)

                save_csv(t4_path, [{
                    "strategy": strat, "N": n_val, "theta": theta,
                    "pcap": pcap_info["filename"],
                    "mean_ttd": m["mean_ttd"], "p50_ttd": m["p50_ttd"],
                    "p95_ttd": m["p95_ttd"],
                    "mean_btd": m["mean_btd"], "p50_btd": m["p50_btd"],
                }], t4_fields)

                print(f"    alarms={m['alarmed']} P={m['precision']:.3f} "
                      f"R={m['recall']:.3f} F1={m['f1']:.3f}")

    print(f"\nT3: {t3_path} ({sum(1 for _ in open(str(t3_path))) - 1} rows)")
    print(f"T4: {t4_path} ({sum(1 for _ in open(str(t4_path))) - 1} rows)")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp1: 前N包策略比较")
    p.add_argument("--strategies", default="A,B,C", help="策略列表")
    p.add_argument("--N-values", default="1,3,5,10,20", help="N 值列表")
    p.add_argument("--theta", type=float, default=0.5)
    args = p.parse_args()
    main(
        [s.strip() for s in args.strategies.split(",")],
        [int(n) for n in args.N_values.split(",")],
        args.theta,
    )
