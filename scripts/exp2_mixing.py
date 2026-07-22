#!/usr/bin/env python3
"""
exp2: 混合比例实验 (Prevalence)
从截断PCAP按比例选文件+截断大文件, LIVE回放以模拟不同挖矿占比

用法:
  python3 scripts/exp2_mixing.py --scenarios R10,R1 --pps 30
"""
import argparse
from _common import *
from typing import List

DEFAULT_SCENARIOS = ["R10", "R1", "R0.1"]
DEFAULT_PPS = 30

SCENARIO_SPEC = {
    "R10":  {"mining": 100, "ratio": 0.10},
    "R1":   {"mining": 100, "ratio": 0.01},
    "R0.1": {"mining": 30,  "ratio": 0.001},
}


def pick_and_truncate(file_list, need_flows, temp_dir):
    """从文件列表中选取足够的流，必要时截断大文件"""
    from scapy.all import IP, TCP, UDP, wrpcap
    from scapy.utils import PcapReader

    picked = []
    total = 0
    for r in file_list:
        if total >= need_flows:
            break
        shortage = need_flows - total
        fn = r["filename"]
        if fn.endswith(".pcapng"):
            fn = fn[:-6] + "pcap"
        src_path = TRUNCATED / r["category"] / fn

        if r["flows"] > shortage * 2:
            out_name = f"_exp2_{shortage}fl_{fn.replace('/', '_')}"
            out_path = temp_dir / out_name
            if not out_path.exists():
                print(f"    Truncating {fn}: {r['flows']} -> {shortage} flows")
                flows_seen = set()
                kept = []
                with PcapReader(str(src_path)) as reader:
                    for p in reader:
                        if IP not in p:
                            continue
                        s, d = p[IP].src, p[IP].dst
                        pr = p[IP].proto
                        sp = dp = 0
                        if TCP in p:
                            sp, dp = p[TCP].sport, p[TCP].dport
                        elif UDP in p:
                            sp, dp = p[UDP].sport, p[UDP].dport
                        if s < d or (s == d and sp < dp):
                            key = f"{s}:{d}:{sp}:{dp}:{pr}"
                        else:
                            key = f"{d}:{s}:{dp}:{sp}:{pr}"
                        flows_seen.add(key)
                        if len(flows_seen) > shortage:
                            break
                        kept.append(p)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                wrpcap(str(out_path), kept)
            picked.append(f"exp2/_tmp/{out_name}")
            total += shortage
            break
        else:
            picked.append(f"truncated/{r['category']}/{fn}")
            total += r["flows"]
    return picked, total


def main(scenarios: List[str] = None, pps: int = DEFAULT_PPS):
    if scenarios is None:
        scenarios = DEFAULT_SCENARIOS

    manifest = read_manifest()
    mining_files = sorted([r for r in manifest if r["category"] == "mining"],
                          key=lambda r: r["filename"])
    benign_files = sorted([r for r in manifest if r["category"] == "benign"],
                          key=lambda r: r["filename"])

    print(f"\n{'='*60}")
    print(f"Experiment 2: Mixed Ratio (Prevalence)")
    print(f"  Scenarios: {scenarios}")
    print(f"  PPS:       {pps}")
    print(f"{'='*60}")

    temp_dir = P / "pcaps" / "exp2" / "_tmp"
    temp_dir.mkdir(parents=True, exist_ok=True)

    t5_rows = []

    for sc in scenarios:
        spec = SCENARIO_SPEC.get(sc)
        if not spec:
            print(f"  Unknown scenario: {sc}")
            continue

        mining_n = spec["mining"]
        benign_n = int(mining_n / spec["ratio"]) - mining_n

        mining_pcaps, m_actual = pick_and_truncate(mining_files, mining_n, temp_dir)
        benign_pcaps, b_actual = pick_and_truncate(benign_files, benign_n, temp_dir)

        ratio_pct = m_actual / (m_actual + b_actual) * 100
        all_files = mining_pcaps + benign_pcaps

        print(f"\n  [{sc}] {m_actual} mining + {b_actual} benign = {ratio_pct:.2f}%")
        print(f"    Replaying {len(all_files)} PCAPs at {pps} pps...")

        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")
        stdout, stderr, elapsed = replay_live(all_files, pps)

        wait_and_shutdown(det)

        flows = parse_flow_log()
        m = compute_metrics(flows, mining_expected=m_actual)

        t5_rows.append({
            "scenario": sc,
            "mining_flows": m_actual,
            "benign_flows": b_actual,
            "total_flows": m["total_flows"],
            "alarmed": m["alarmed"],
            "tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "tn": m["tn"],
            "precision": m["precision"],
            "recall": m["recall"],
            "f1": m["f1"],
            "fp_per_1k": m["fp_per_1k"],
            "replay_seconds": round(elapsed, 0),
            "pps": pps,
        })

        print(f"    alarms={m['alarmed']} P={m['precision']:.3f} "
              f"R={m['recall']:.3f} F1={m['f1']:.3f} FP/1k={m['fp_per_1k']}")

    save_csv(RESULTS / "T5_prevalence.csv", t5_rows, [
        "scenario", "mining_flows", "benign_flows", "total_flows", "alarmed",
        "tp", "fp", "fn", "tn",
        "precision", "recall", "f1", "fp_per_1k",
        "replay_seconds", "pps",
    ])
    print(f"\nT5: {RESULTS / 'T5_prevalence.csv'}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp2: 混合比例实验")
    p.add_argument("--scenarios", default="R10,R1,R0.1", help="场景")
    p.add_argument("--pps", type=int, default=30)
    args = p.parse_args()
    main([s.strip() for s in args.scenarios.split(",")], args.pps)
