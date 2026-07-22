#!/usr/bin/env python3
"""
exp4: 压力测试
不同 pps 下的 detector 吞吐上限，循环回放测量 CPU/RSS/丢包率

用法:
  python3 scripts/exp4_stress.py --pps 1000,5000,10000,20000
"""
import json, time, argparse
from _common import *
from typing import List


def main(pps_values: List[int] = None, instance: str = "S1"):
    if pps_values is None:
        pps_values = [1000, 5000, 10000, 20000]

    print(f"\n{'='*60}")
    print(f"Experiment 4: Stress Test")
    print(f"  Instance: {instance}")
    print(f"  PPS values: {pps_values}")
    print(f"{'='*60}")

    test_pcap = "truncated/mining/miner_submit.pcap"
    t7_rows = []

    for pps in pps_values:
        print(f"\n--- {pps} pps ---")

        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")

        loops = max(3, int((5 * 60) / (10000 / pps)))
        print(f"  Looping {loops}x at {pps} pps...")

        t0 = time.time()
        for loop in range(loops):
            replay_live(test_pcap, pps=pps)
        elapsed = time.time() - t0

        wait_and_shutdown(det)

        sys_log = LOGS / "system_log.jsonl"
        cpu_vals, rss_vals, pps_recv, pps_proc = [], [], [], []
        if sys_log.exists():
            for line in open(str(sys_log)):
                s = json.loads(line)
                cpu_vals.append(s.get("cpu_percent", 0))
                rss_vals.append(s.get("rss_mb", 0))
                pps_recv.append(s.get("received_pps", 0))
                pps_proc.append(s.get("processed_pps", 0))

        t7_rows.append({
            "instance": instance,
            "target_pps": pps,
            "actual_pps": round(sum(pps_recv) / max(len(pps_recv), 1), 1),
            "processed_pps": round(sum(pps_proc) / max(len(pps_proc), 1), 1),
            "cpu_mean": round(sum(cpu_vals) / max(len(cpu_vals), 1), 1),
            "cpu_peak": max(cpu_vals) if cpu_vals else 0,
            "rss_peak": max(rss_vals) if rss_vals else 0,
            "drop_rate": round(
                max(0, 1 - sum(pps_proc) / max(sum(pps_recv), 1)) * 100, 2
            ),
            "elapsed_s": round(elapsed, 0),
        })

        print(f"  => processed={t7_rows[-1]['processed_pps']}pps "
              f"drop={t7_rows[-1]['drop_rate']}% "
              f"CPU={t7_rows[-1]['cpu_mean']}% RSS={t7_rows[-1]['rss_peak']}MB")

    save_csv(RESULTS / "T7_instance_performance.csv", t7_rows, [
        "instance", "target_pps", "actual_pps", "processed_pps",
        "cpu_mean", "cpu_peak", "rss_peak", "drop_rate", "elapsed_s",
    ])
    print(f"\nT7: {RESULTS / 'T7_instance_performance.csv'}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp4: 压力测试")
    p.add_argument("--pps", default="1000,5000,10000,20000")
    p.add_argument("--instance", default="S1", choices=["S1", "S2"])
    args = p.parse_args()
    main([int(x) for x in args.pps.split(",")], args.instance)
