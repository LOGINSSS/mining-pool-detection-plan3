#!/usr/bin/env python3
"""
D11-D13 混合比例实验 — 200pps 重放版
复用已生成的 mixed_R10/R1/R0.1.pcap，不再重新合并

用法: nohup python3 scripts/replay_mixed_200pps.py > /tmp/replay_200pps.log 2>&1 &
产出: results_tables/T5_prevalence_200pps.csv
"""
import subprocess, json, yaml, time, csv, os, sys
from pathlib import Path

P = Path("/home/ubuntu/mining-pool-detection-plan3")
CONFIG = P / "configs/detector_config.yaml"
RESULTS = P / "results_tables"
LOGS = P / "logs"
MIXED_DIR = P / "pcaps" / "mixed_gen"
RESULTS.mkdir(parents=True, exist_ok=True)

PPS = 200

SCENARIOS = [
    ("R10",  MIXED_DIR / "mixed_R10.pcap",   100,  812),   # ~11% mining
    ("R1",   MIXED_DIR / "mixed_R1.pcap",    100,  9744),  # ~1% mining
    ("R0.1", MIXED_DIR / "mixed_R0.1.pcap",   30,  29970), # ~0.1% mining
]


def run_one(scenario: str, pcap_path: Path, mining_n: int, benign_est: int):
    if not pcap_path.exists():
        print(f"[SKIP] {scenario}: {pcap_path} not found")
        return None

    ratio = round(mining_n / (mining_n + benign_est) * 100, 2)
    size_mb = pcap_path.stat().st_size / 1e6
    print(f"\n{'='*60}")
    print(f"[{scenario}] mining={mining_n} benign≈{benign_est} ratio≈{ratio}%")
    print(f"[{scenario}] PCAP: {pcap_path.name} ({size_mb:.0f} MB)")
    print(f"[{scenario}] PPS={PPS}")
    print(f"{'='*60}")

    # ---- Cleanup ----
    for lf in [LOGS / "packet_log.jsonl", LOGS / "flow_log.jsonl", LOGS / "system_log.jsonl"]:
        if lf.exists():
            lf.unlink()
    ready = LOGS / ".detector_ready"
    if ready.exists():
        ready.unlink()

    # ---- Start detector ----
    print(f"[{scenario}] Starting detector...")
    det = subprocess.Popen(
        ["docker", "compose", "exec", "-T", "detector",
         "python3", "/app/main.py", "--mode", "live", "--interface", "eth0"],
        cwd=str(P), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # ---- Wait for ready ----
    waited = 0
    while waited < 120:
        if ready.exists():
            print(f"[{scenario}] Detector ready after {waited*0.5:.0f}s")
            break
        time.sleep(0.5)
        waited += 1
    else:
        print(f"[{scenario}] WARNING: detector not ready after 60s, proceeding anyway")
    time.sleep(2)

    # ---- Replay ----
    timeout = max(600, int(size_mb * 0.15 * 60))  # rough: ~0.15 min/MB at 200pps, generous margin
    print(f"[{scenario}] Replaying {pcap_path.name} at {PPS}pps (timeout={timeout}s)...")
    t0 = time.time()

    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "replay",
         "tcpreplay", f"--intf1=eth0", f"--pps={PPS}",
         f"/pcaps/mixed_gen/{pcap_path.name}"],
        cwd=str(P), capture_output=True, text=True, timeout=timeout
    )
    elapsed = time.time() - t0
    print(f"[{scenario}] Replay done in {elapsed:.0f}s")
    if result.stdout:
        for line in result.stdout.strip().split("\n"):
            if "Actual" in line or "Flows" in line:
                print(f"  tcpreplay: {line.strip()}")

    # ---- Grace period for final packets ----
    time.sleep(10)

    # ---- Stop detector ----
    subprocess.run(
        ["docker", "compose", "exec", "-T", "detector",
         "pkill", "-INT", "-f", "main.py"],
        cwd=str(P), capture_output=True, timeout=10
    )
    time.sleep(3)
    try:
        det.wait(timeout=5)
    except:
        det.kill()

    # ---- Parse results ----
    fl = LOGS / "flow_log.jsonl"
    flows = []
    if fl.exists():
        flows = [json.loads(l) for l in open(str(fl)).readlines() if l.strip()]
    else:
        print(f"[{scenario}] WARNING: flow_log.jsonl not found!")

    total = len(flows)
    alarmed = sum(1 for f in flows if f.get("alarmed"))
    tp_est = min(alarmed, mining_n)  # best-effort: alarmed flows that are mining
    fp_est = max(0, alarmed - mining_n)
    pr = tp_est / alarmed if alarmed > 0 else 0
    rc = tp_est / mining_n if mining_n > 0 else 0
    f1 = 2 * pr * rc / (pr + rc) if (pr + rc) > 0 else 0
    fp_per_1k = round(fp_est * 1000 / max(total, 1), 1)

    row = {
        "scenario": scenario,
        "mining_flows": mining_n,
        "benign_flows_est": benign_est,
        "actual_ratio_pct": ratio,
        "total_flows": total,
        "alarmed": alarmed,
        "tp_est": tp_est,
        "precision": round(pr, 4),
        "recall": round(rc, 4),
        "f1": round(f1, 4),
        "fp_per_1k": fp_per_1k,
        "replay_seconds": round(elapsed, 0),
        "pps": PPS,
    }

    print(f"  => total={total} alarmed={alarmed} tp={tp_est} fp={fp_est} "
          f"precision={pr:.4f} recall={rc:.4f} f1={f1:.4f} fp/1k={fp_per_1k}")

    return row


# ============================================================
# Main
# ============================================================
cfg = yaml.safe_load(open(CONFIG))
cfg["alarm"]["strategy"] = "A"
cfg["alarm"]["N"] = 1
cfg["alarm"]["theta"] = 0.5
yaml.dump(cfg, open(CONFIG, "w"))

CSV_PATH = RESULTS / "T5_prevalence_200pps.csv"
fieldnames = [
    "scenario", "mining_flows", "benign_flows_est", "actual_ratio_pct",
    "total_flows", "alarmed", "tp_est",
    "precision", "recall", "f1", "fp_per_1k",
    "replay_seconds", "pps",
]

with open(CSV_PATH, "w", newline="") as f:
    csv.DictWriter(f, fieldnames=fieldnames).writeheader()

for name, pcap, mining_n, benign_est in SCENARIOS:
    row = run_one(name, pcap, mining_n, benign_est)
    if row:
        with open(CSV_PATH, "a", newline="") as f:
            csv.DictWriter(f, fieldnames=fieldnames).writerow(row)
        print(f"[{name}] ✓ saved to {CSV_PATH}")

print(f"\n{'='*60}")
print(f"All done. Results: {CSV_PATH}")
print(f"{'='*60}")
