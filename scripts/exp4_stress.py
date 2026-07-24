#!/usr/bin/env python3
"""
exp4: 压力测试 — R0.1 单次回放, 每档位等30s处理完再下一轮

用法: python3 scripts/exp4_stress.py --pps 1000,5000,10000,20000
产出: T7_instance_performance.csv, T8_latency_breakdown.csv
"""
import json, time, subprocess, argparse, csv
from pathlib import Path
from _common import *

PCAP = "exp2/R0.1.pcap"
WAIT_DRAIN = 30  # 每轮结束后等 detector 处理的秒数


def disable_mac_learning():
    """禁用 expnet 桥上所有 veth 端口的 MAC 学习, 替代 tcprewrite 广播 MAC"""
    veth_dir = Path("/sys/class/net")
    count = 0
    for d in veth_dir.iterdir():
        if not d.name.startswith("veth"):
            continue
        learning_path = d / "brport" / "learning"
        if not learning_path.exists():
            continue
        try:
            subprocess.run(
                ["sudo", "bridge", "link", "set", "dev", d.name,
                 "learning", "off"], timeout=5
            )
            val = learning_path.read_text().strip()
            print(f"  MAC learning {d.name}: {val}", end="  ")
            count += 1
        except Exception as e:
            print(f"  {d.name}: {e}", end="  ")
    print(f"({count} ports)")


def parse_syslog(log_path: Path) -> dict:
    """解析 system_log.jsonl 全量, 返回 T7 + T8 聚合指标"""
    cpu, rss, proc_pps = [], [], []
    pre_ms, inf_ms, e2e_ms, p95_vals = [], [], [], []
    total_recv = 0
    total_elapsed = 0

    if not log_path.exists():
        return {}, {}

    for line in open(str(log_path)):
        try:
            d = json.loads(line)
        except Exception:
            continue
        cpu.append(d.get("cpu_percent", 0))
        rss.append(d.get("rss_mb", 0))
        proc_pps.append(d.get("processed_pps", 0))
        total_recv = d.get("packets_received", total_recv)
        if "elapsed_seconds" in d:
            total_elapsed = d["elapsed_seconds"]
        if "preprocess_p50_ms" in d:
            pre_ms.append(d["preprocess_p50_ms"])
        if "inference_p50_ms" in d:
            inf_ms.append(d["inference_p50_ms"])
        if "e2e_p50_ms" in d:
            e2e_ms.append(d["e2e_p50_ms"])
        if "e2e_p95_ms" in d:
            p95_vals.append(d["e2e_p95_ms"])

    n = len(cpu)
    if n == 0:
        return {}, {}

    total_pre = sum(pre_ms)
    total_inf = sum(inf_ms)
    total_e2e = sum(e2e_ms)

    t7 = {
        "elapsed": total_elapsed,
        "samples": n,
        "actual_pps": round(total_recv / total_elapsed, 1) if total_elapsed > 0 else 0,
        "processed_pps": round(sum(proc_pps) / n, 1) if n else 0,
        "cpu_mean": round(sum(cpu) / n, 1),
        "cpu_peak": max(cpu) if cpu else 0,
        "rss_peak": max(rss) if rss else 0,
        "p95_ms": round(sum(p95_vals) / len(p95_vals), 2) if p95_vals else 0,
        "drop_pct": round(max(0, 1 - sum(proc_pps) / max(total_recv / max(total_elapsed, 0.1), 1)) * 100, 2) if total_recv > 0 else 0,
    }
    t8 = {
        "parse_ms": 0,
        "preprocess_ms": round(total_pre / len(pre_ms), 3) if pre_ms else 0,
        "inference_ms": round(total_inf / len(inf_ms), 3) if inf_ms else 0,
        "aggregate_ms": round((total_e2e - total_pre - total_inf) / max(len(e2e_ms), 1), 3),
        "end_to_end_ms": round(total_e2e / len(e2e_ms), 3) if e2e_ms else 0,
    }
    return t7, t8


def main(pps_values=None, instance="S1"):
    if pps_values is None:
        pps_values = [1000, 5000, 10000, 20000]

    print(f"\n{'='*60}")
    print(f"Experiment 4: Stress Test")
    print(f"  PCAP:     {PCAP} (112k pkts, single pass)")
    print(f"  Instance: {instance}")
    print(f"  Drain:    {WAIT_DRAIN}s after each replay")
    print(f"  PPS:      {pps_values}")
    print(f"{'='*60}")

    disable_mac_learning()

    t7_rows = []
    t8_rows = []

    for pps in pps_values:
        print(f"\n--- {pps} pps ---")

        for lf in [LOGS / "packet_log.jsonl", LOGS / "flow_log.jsonl",
                   LOGS / "system_log.jsonl", LOGS / ".detector_ready"]:
            if lf.exists(): lf.unlink()

        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")
        print(f"  Detector ready")

        # 单次回放
        print(f"  Replaying...", end=" ", flush=True)
        replay_live(PCAP, pps=pps)
        print("done")

        # 等 detector 处理完积压
        print(f"  Waiting {WAIT_DRAIN}s for detector to drain ...")
        wait_and_shutdown(det)

        # 解析
        t7, t8 = parse_syslog(LOGS / "system_log.jsonl")
        t7["instance"] = instance
        t7["target_pps"] = pps
        flows = parse_flow_log()
        t7["flows_s"] = round(len(flows) / max(t7.get("elapsed", 1), 1), 2) if flows else 0
        t8["instance"] = instance
        t8["pps"] = pps

        print(f"  => recv={t7.get('actual_pps',0)}pps "
              f"proc={t7.get('processed_pps',0)}pps "
              f"drop={t7.get('drop_pct',0)}% "
              f"CPU={t7.get('cpu_mean',0)}% "
              f"RSS={t7.get('rss_peak',0)}MB "
              f"p95={t7.get('p95_ms',0)}ms")

        t7.pop("elapsed", None)  # 内部用，不写表
        t7_rows.append(t7)
        t8_rows.append(t8)

        if t7.get("drop_pct", 100) > 0.1:
            print(f"  *** Drop >0.1%, stopping")
            break

    save_csv(RESULTS / "T7_instance_performance.csv", t7_rows, [
        "instance", "target_pps", "actual_pps", "processed_pps",
        "flows_s", "cpu_mean", "cpu_peak", "rss_peak", "p95_ms", "drop_pct", "samples",
    ])
    save_csv(RESULTS / "T8_latency_breakdown.csv", t8_rows, [
        "instance", "pps", "parse_ms", "preprocess_ms", "inference_ms",
        "aggregate_ms", "end_to_end_ms",
    ])
    print(f"\nT7: {RESULTS / 'T7_instance_performance.csv'}")
    print(f"T8: {RESULTS / 'T8_latency_breakdown.csv'}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp4: 压力测试")
    p.add_argument("--pps", default="1000,5000,10000,20000")
    p.add_argument("--instance", default="S1", choices=["S1", "S2"])
    args = p.parse_args()
    main([int(x) for x in args.pps.split(",")], args.instance)
