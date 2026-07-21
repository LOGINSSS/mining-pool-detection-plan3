#!/usr/bin/env python3
"""
D7-D10 LIVE 网格实验
每个参数组合独立 LIVE 重放 → 真实流超时 → 真实告警
15组合 × 6 PCAP = 90 次独立重放
"""
import subprocess, json, yaml, time, csv, sys
from pathlib import Path
import numpy as np

PROJECT = Path("/home/ubuntu/mining-pool-detection-plan3")
CONFIG = PROJECT / "configs/detector_config.yaml"
RESULTS = PROJECT / "results_tables"
LOGS = PROJECT / "logs"

PCAPS = [
    ("mining/miner_submit.pcap", "MINING", "BTC"),
    ("mining/ETC2.pcap", "MINING", "ETC"),
    ("mining/xmr2_1.pcap", "MINING", "XMR"),
    ("mining/xmr2_2.pcap", "MINING", "XMR"),
    ("benign/ISCX/NonVPN-PCAPs-01/facebook_audio1a.pcap", "BENIGN", "Streaming"),
    ("benign/ISCX/NonVPN-PCAPs-01/facebook_audio2a.pcap", "BENIGN", "Streaming"),
]

STRATEGIES = ["A", "B", "C"]
N_VALUES = [1, 3, 5, 10, 20]
THETA = 0.5


def write_config(strategy, N):
    cfg = yaml.safe_load(CONFIG.read_text())
    cfg["alarm"]["strategy"] = strategy
    cfg["alarm"]["N"] = N
    cfg["alarm"]["theta"] = THETA
    CONFIG.write_text(yaml.dump(cfg, default_flow_style=False))


def run_one_combo(strategy, N, run_id):
    """一个参数组合下重放全部 6 个 PCAP"""
    print(f"\n{'='*50}")
    print(f"[{run_id}/15] Strategy={strategy} N={N} theta={THETA}")
    print(f"{'='*50}")

    write_config(strategy, N)
    rows = []

    for pcap_path, truth, subtype in PCAPS:
        full = PROJECT / "pcaps" / pcap_path
        if not full.exists():
            print(f"  SKIP {pcap_path}")
            continue
        pcap_name = pcap_path.split("/")[-1]

        # 清理日志
        for lf in [LOGS / "packet_log.jsonl", LOGS / "flow_log.jsonl"]:
            if lf.exists():
                lf.unlink()

        # 启动 detector
        det = subprocess.Popen(
            ["docker", "compose", "exec", "-T", "detector",
             "python3", "/app/main.py", "--mode", "live", "--interface", "eth0"],
            cwd=str(PROJECT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(5)  # 等模型加载

        # tcpreplay
        size_mb = full.stat().st_size / 1e6
        timeout = max(60, int(size_mb * 10))  # 秒级，大文件给足够时间
        print(f"  {pcap_name} ({truth}, {size_mb:.0f}MB)...", end=" ", flush=True)
        try:
            subprocess.run(
                ["docker", "compose", "exec", "-T", "replay",
                 "tcpreplay", "--intf1=eth0", "--pps=1000",
                 f"/pcaps/{pcap_path}"],
                cwd=str(PROJECT), capture_output=True, timeout=timeout
            )
        except subprocess.TimeoutExpired:
            print("TIMEOUT")

        # 等待流处理 + 优雅关闭（发 SIGINT 触发 shutdown → force cleanup）
        time.sleep(8)
        subprocess.run(
            ["docker", "compose", "exec", "-T", "detector",
             "pkill", "-INT", "-f", "main.py"],
            cwd=str(PROJECT), capture_output=True, timeout=10
        )
        time.sleep(3)
        try:
            det.wait(timeout=5)
        except subprocess.TimeoutExpired:
            det.kill()
            time.sleep(2)

        # 解析 flow log
        flow_log = LOGS / "flow_log.jsonl"
        flows = []
        if flow_log.exists():
            for line in flow_log.read_text().strip().split("\n"):
                if line.strip():
                    flows.append(json.loads(line))

        tp = sum(1 for f in flows if f.get("alarmed") and truth == "MINING")
        fp = sum(1 for f in flows if f.get("alarmed") and truth == "BENIGN")
        fn = sum(1 for f in flows if not f.get("alarmed") and truth == "MINING")
        tn = sum(1 for f in flows if not f.get("alarmed") and truth == "BENIGN")

        ttds = [f.get("ttd_ms", 0) for f in flows if f.get("alarmed") and truth == "MINING" and f.get("ttd_ms", 0) > 0]
        btds = [f.get("btd_bytes", 0) for f in flows if f.get("alarmed") and truth == "MINING" and f.get("btd_bytes", 0) > 0]

        pr = tp / (tp+fp) if (tp+fp) > 0 else 0
        rc = tp / (tp+fn) if (tp+fn) > 0 else 0
        f1 = 2*pr*rc/(pr+rc) if (pr+rc) > 0 else 0

        row = {
            "run": run_id, "strategy": strategy, "N": N, "theta": THETA,
            "pcap": pcap_name, "truth": truth, "subtype": subtype,
            "n_flows": tp+fp+tn+fn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(pr, 4), "recall": round(rc, 4), "f1": round(f1, 4),
            "mean_ttd": round(sum(ttds)/len(ttds), 1) if ttds else -1,
            "p50_ttd": round(sorted(ttds)[len(ttds)//2], 1) if ttds else -1,
            "p95_ttd": round(sorted(ttds)[min(int(len(ttds)*0.95), len(ttds)-1)], 1) if len(ttds) >= 3 else (-1 if not ttds else round(sorted(ttds)[-1], 1)),
            "mean_btd": round(sum(btds)/len(btds), 1) if btds else -1,
            "p50_btd": round(sorted(btds)[len(btds)//2], 1) if btds else -1,
        }
        rows.append(row)
        print(f"flows={tp+fp+tn+fn} tp={tp} fp={fp} fn={fn} f1={f1:.4f}")

    return rows


def main():
    print("D7-D10 LIVE Grid Experiment (Full Replay)")
    print(f"15 combos x {len(PCAPS)} PCAPs = {15*len(PCAPS)} runs\n")

    RESULTS.mkdir(parents=True, exist_ok=True)
    all_rows = []

    run_id = 0
    for strategy in STRATEGIES:
        for N in N_VALUES:
            run_id += 1
            rows = run_one_combo(strategy, N, run_id)
            all_rows.extend(rows)

    # Save
    t3 = RESULTS / "T3_prefix_strategy.csv"
    fields = ["run", "strategy", "N", "theta", "pcap", "truth", "subtype",
              "n_flows", "tp", "fp", "fn", "tn",
              "precision", "recall", "f1",
              "mean_ttd", "p50_ttd", "p95_ttd", "mean_btd", "p50_btd"]
    with open(t3, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(all_rows)
    print(f"\nT3 saved: {t3} ({len(all_rows)} rows)")

    # T4 = T3 子集
    t4 = RESULTS / "T4_detection_delay.csv"
    t4f = ["strategy", "N", "pcap", "mean_ttd", "p50_ttd", "p95_ttd", "mean_btd", "p50_btd"]
    with open(t4, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=t4f, extrasaction="ignore")
        w.writeheader()
        w.writerows(all_rows)
    print(f"T4 saved: {t4}")

    print("\nDone!")

if __name__ == "__main__":
    main()
