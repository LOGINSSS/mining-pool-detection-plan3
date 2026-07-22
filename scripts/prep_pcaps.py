#!/usr/bin/env python3
"""
prep_pcaps.py — 流截断前置脚本

对 pcaps/mining/ 和 pcaps/benign/ 下所有 PCAP 按五元组分流，
每条流保留前 N 个包，输出截断 PCAP 和流数清单。

用法:
  python3 scripts/prep_pcaps.py                  # 默认保留前 20 包
  python3 scripts/prep_pcaps.py --max-packets 10  # 自定义截断数

产出:
  pcaps/truncated/mining/*.pcap    — 截断后挖矿流量
  pcaps/truncated/benign/*.pcap    — 截断后良性流量
  pcaps/truncated/manifest.csv     — 流数清单 (filename 指向实际 .pcap 文件)
"""
import csv
import sys
from pathlib import Path
from collections import OrderedDict

try:
    from scapy.all import wrpcap, IP, TCP, UDP
    from scapy.utils import PcapReader
except ImportError:
    print("Error: scapy required. Install with: pip3 install scapy")
    sys.exit(1)


def extract_5tuple(pkt):
    """从 scapy 包提取五元组，非 IP 包返回 None"""
    if IP not in pkt:
        return None
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto = pkt[IP].proto
    if TCP in pkt:
        return (src_ip, dst_ip, pkt[TCP].sport, pkt[TCP].dport, proto)
    elif UDP in pkt:
        return (src_ip, dst_ip, pkt[UDP].sport, pkt[UDP].dport, proto)
    # 非 TCP/UDP: 用 0 端口
    return (src_ip, dst_ip, 0, 0, proto)


def flow_key(five_tuple):
    """双向流合并 key"""
    src, dst, sp, dp, proto = five_tuple
    if (src < dst) or (src == dst and sp < dp):
        return f"{src}:{dst}:{sp}:{dp}:{proto}"
    return f"{dst}:{src}:{dp}:{sp}:{proto}"


def truncate_one(pcap_in: Path, pcap_out: Path, max_packets: int):
    """
    读取 PCAP → 按流分组 → 每流保留前 max_packets 包
    使用 PcapReader 流式读取，避免 OOM（大文件不一次性加载）
    Returns: (flow_count, packet_count)
    """
    from scapy.utils import PcapReader

    size_mb = pcap_in.stat().st_size / (1024 * 1024)
    print(f"  Reading {pcap_in.name} ({size_mb:.0f} MB)...", end=" ", flush=True)

    flows = OrderedDict()       # key → [packets]
    packet_count = 0
    flow_keys_finished = set()   # 已截满的流，后续跳过

    try:
        with PcapReader(str(pcap_in)) as reader:
            for p in reader:
                packet_count += 1
                ft = extract_5tuple(p)
                if ft is None:
                    continue
                key = flow_key(ft)
                if key in flow_keys_finished:
                    continue  # 该流已满，跳过
                if key not in flows:
                    flows[key] = []
                flows[key].append(p)
                if len(flows[key]) >= max_packets:
                    flow_keys_finished.add(key)
                    # 所有已知流都满了就可以提前退出
                    if len(flow_keys_finished) >= len(flows) and len(flows) > 0:
                        # 再读一小段确认没有新流
                        pass  # 继续读完（PCAP通常不大到需要优化）
    except Exception as e:
        print(f"\n  WARNING: stream read error on {pcap_in.name}: {e}")
        if not flows:
            return 0, 0

    # 保持流首次出现顺序展平
    truncated = []
    for pkts_list in flows.values():
        truncated.extend(pkts_list)

    pcap_out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(pcap_out), truncated)
    out_mb = round(pcap_out.stat().st_size / (1024 * 1024), 2)

    print(f"→ {len(flows)} flows, {len(truncated)}/{packet_count} pkts → {out_mb} MB")
    return len(flows), len(truncated)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="PCAP 流截断预处理")
    parser.add_argument("--max-packets", type=int, default=20,
                        help="每流保留最大包数 (default: 20)")
    parser.add_argument("--project-root", type=str,
                        default="/home/ubuntu/mining-pool-detection-plan3",
                        help="项目根目录")
    args = parser.parse_args()

    root = Path(args.project_root)
    src_dirs = {
        "mining": root / "pcaps" / "mining",
        "benign": root / "pcaps" / "benign",
    }
    out_base = root / "pcaps" / "truncated"
    manifest_path = out_base / "manifest.csv"

    # 创建输出目录（不清除已有文件，支持断点续跑）
    out_base.mkdir(parents=True, exist_ok=True)

    manifest_rows = []

    for category, src_dir in src_dirs.items():
        if not src_dir.exists():
            print(f"[SKIP] {src_dir} not found")
            continue

        out_dir = out_base / category
        out_dir.mkdir(parents=True, exist_ok=True)

        # 递归查找所有 pcap/pcapng
        pcap_files = sorted(
            list(src_dir.glob("**/*.pcap")) +
            list(src_dir.glob("**/*.pcapng"))
        )

        print(f"\n{'='*50}")
        print(f"[{category}] {len(pcap_files)} PCAPs → max {args.max_packets} pkts/flow")
        print(f"{'='*50}")

        for pcap_in in pcap_files:
            # 保持相对子目录结构
            rel = pcap_in.relative_to(src_dir)
            pcap_out = out_dir / rel.with_suffix(".pcap")  # pcapng → pcap
            # manifest 记录实际输出文件名（已统一为 .pcap）
            out_rel = str(rel.with_suffix(".pcap"))

            # 跳过已有的
            if pcap_out.exists():
                print(f"  [SKIP] {rel} → already exists")
                # 补 manifest 记录（用流式读取已截断的小文件）
                flows_set = set()
                pkt_count = 0
                try:
                    with PcapReader(str(pcap_out)) as reader:
                        for p in reader:
                            pkt_count += 1
                            ft = extract_5tuple(p)
                            if ft:
                                flows_set.add(flow_key(ft))
                except Exception:
                    pkt_count = 0
                manifest_rows.append({
                    "filename": out_rel, "category": category,
                    "flows": len(flows_set), "packets": pkt_count,
                    "size_mb": round(pcap_out.stat().st_size/(1024*1024), 2),
                })
                continue

            try:
                n_flows, n_pkts = truncate_one(pcap_in, pcap_out, args.max_packets)
                size_mb = round(pcap_out.stat().st_size / (1024 * 1024), 2)
                manifest_rows.append({
                    "filename": out_rel,
                    "category": category,
                    "flows": n_flows,
                    "packets": n_pkts,
                    "size_mb": size_mb,
                })
            except Exception as e:
                print(f"  ERROR: {e}")

    # 写 manifest
    with open(manifest_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["filename", "category", "flows", "packets", "size_mb"])
        w.writeheader()
        for row in manifest_rows:
            w.writerow(row)

    total_flows = sum(r["flows"] for r in manifest_rows)
    total_pkts = sum(r["packets"] for r in manifest_rows)
    print(f"\n✓ Done. {len(manifest_rows)} PCAPs → {total_flows} flows, {total_pkts} packets")
    print(f"  Manifest: {manifest_path}")
    print(f"  Output:   {out_base}/")


if __name__ == "__main__":
    main()
