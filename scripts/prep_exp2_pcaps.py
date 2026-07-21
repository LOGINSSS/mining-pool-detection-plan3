#!/usr/bin/env python3
"""
prep_exp2_pcaps.py — 实验二前置：按混合比例构建回放 PCAP

用法: python3 scripts/prep_exp2_pcaps.py

产出:
  pcaps/exp2/R10.pcap
  pcaps/exp2/R1.pcap
  pcaps/exp2/R0.1.pcap
  pcaps/exp2/manifest_exp2.csv
"""
import subprocess, csv, sys, argparse
from pathlib import Path
from collections import defaultdict

P = Path(__file__).resolve().parent.parent
MANIFEST = P / "pcaps" / "truncated" / "manifest.csv"
TRUNCATED = P / "pcaps" / "truncated"
OUT_DIR = P / "pcaps" / "exp2"
OUT_DIR.mkdir(parents=True, exist_ok=True)

SCENARIO_MINING = {"R10": 100, "R1": 100, "R0.1": 30}
SCENARIO_RATIO  = {"R10": 0.10, "R1": 0.01, "R0.1": 0.001}


def read_manifest():
    by_cat = defaultdict(list)
    with open(MANIFEST, newline="") as f:
        for r in csv.DictReader(f):
            r["flows"] = int(r["flows"])
            r["packets"] = int(r["packets"])
            by_cat[r["category"]].append(r)
    for cat in by_cat:
        by_cat[cat].sort(key=lambda r: r["filename"])
    return by_cat


def truncated_path(row):
    fn = row["filename"]
    if fn.endswith(".pcapng"):
        fn = fn[:-6] + "pcap"
    return TRUNCATED / row["category"] / fn


def select_files(file_list, need_flows, category):
    """字母序选文件，最后一个可截断"""
    picked = []; total = 0
    temp_dir = OUT_DIR / "_tmp"
    temp_dir.mkdir(parents=True, exist_ok=True)

    for r in file_list:
        if total >= need_flows:
            break
        shortage = need_flows - total
        src = truncated_path(r)

        if r["flows"] > shortage * 2:
            # 截断最后一个大文件
            out_name = f"_trunc_{shortage}fl_{r['filename'].replace('/', '_')}"
            out_path = temp_dir / out_name
            if not out_path.exists():
                print(f"    Truncating {r['filename']}: {r['flows']} -> {shortage} flows")
                # 用 scapy 流级截断
                from scapy.all import IP, TCP, UDP, wrpcap
                from scapy.utils import PcapReader
                flows_seen = set(); kept = []
                with PcapReader(str(src)) as reader:
                    for p in reader:
                        if IP not in p: continue
                        s, d = p[IP].src, p[IP].dst; pr = p[IP].proto
                        sp = dp = 0
                        if TCP in p: sp, dp = p[TCP].sport, p[TCP].dport
                        elif UDP in p: sp, dp = p[UDP].sport, p[UDP].dport
                        key = f"{s}:{d}:{sp}:{dp}:{pr}" if (s < d or (s == d and sp < dp)) else f"{d}:{s}:{dp}:{sp}:{pr}"
                        flows_seen.add(key)
                        if len(flows_seen) > shortage: break
                        kept.append(p)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                wrpcap(str(out_path), kept)
            picked.append((out_path, shortage))
            total += shortage
            break
        else:
            picked.append((src, r["flows"]))
            total += r["flows"]
    return picked, total


def main():
    by_cat = read_manifest()
    mining = by_cat["mining"]; benign = by_cat["benign"]
    print(f"Mining: {sum(r['flows'] for r in mining)} flows in {len(mining)} files")
    print(f"Benign: {sum(r['flows'] for r in benign)} flows in {len(benign)} files")

    manifest_rows = []

    for sc in ["R10", "R1", "R0.1"]:
        mn = SCENARIO_MINING[sc]; ratio = SCENARIO_RATIO[sc]
        bn = int(mn / ratio) - mn

        m_files, m_flows = select_files(mining, mn, "mining")
        b_files, b_flows = select_files(benign, bn, "benign")
        actual_ratio = m_flows / (m_flows + b_flows)

        print(f"\n{'='*50}")
        print(f"  {sc}: {m_flows} mining + {b_flows} benign = {actual_ratio:.4%}")
        print(f"{'='*50}")

        out_path = OUT_DIR / f"{sc}.pcap"
        all_paths = [str(p[0]) for p in m_files + b_files]
        print(f"  Merging {len(all_paths)} files -> {out_path} ...")
        from scapy.utils import PcapReader
        from scapy.all import wrpcap
        packets = []
        for fp in all_paths:
            with PcapReader(fp) as r:
                for pkt in r:
                    packets.append(pkt)
        wrpcap(str(out_path), packets)
        mb = round(out_path.stat().st_size / (1024*1024), 1)
        print(f"  Done: {out_path.name} ({mb} MB)")

        manifest_rows.append({
            "scenario": sc, "target_ratio": ratio,
            "mining_flows": m_flows, "benign_flows": b_flows,
            "actual_ratio": round(actual_ratio, 6),
        })

    # 写 manifest
    manifest_path = OUT_DIR / "manifest_exp2.csv"
    with open(manifest_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scenario","target_ratio","mining_flows","benign_flows","actual_ratio"])
        w.writeheader()
        w.writerows(manifest_rows)
    print(f"\nDone. {manifest_path}")


if __name__ == "__main__":
    main()
