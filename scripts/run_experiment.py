#!/usr/bin/env python3
"""
run_experiment.py — Plan3 统一实验入口

用法:
  python3 scripts/run_experiment.py exp0 --pcap <path>
  python3 scripts/run_experiment.py exp1 [--strategies A,B,C] [--N-values 1,3,5,10,20]
  python3 scripts/run_experiment.py exp2 [--scenarios R10,R1,R0.1] [--pps 200]
  python3 scripts/run_experiment.py exp3 [--conditions N0,N1,N2]
  python3 scripts/run_experiment.py exp4 [--pps 1000,5000,10000,20000] [--instance S1]

产出:
  results_tables/T3_prefix_strategy.csv
  results_tables/T4_detection_delay.csv
  results_tables/T5_prevalence.csv
  results_tables/T6_network_conditions.csv
  results_tables/T7_instance_performance.csv
  results_tables/T8_latency_breakdown.csv
  results_tables/T9_flow_alarm_log.csv  (按实验自动生成)
"""
import subprocess
import json
import yaml
import time
import csv
import os
import sys
import random
import argparse
from pathlib import Path
from typing import List, Dict, Optional, Tuple

# ── Project paths ───────────────────────────────────────────
P = Path(os.environ.get("PLAN3_ROOT", "/home/ubuntu/mining-pool-detection-plan3"))
CONFIG = P / "configs" / "detector_config.yaml"
TRUNCATED = P / "pcaps" / "truncated"
MANIFEST = TRUNCATED / "manifest.csv"
LOGS = P / "logs"
RESULTS = P / "results_tables"
RESULTS.mkdir(parents=True, exist_ok=True)

# ── Default parameters ──────────────────────────────────────
DEFAULT_STRATEGIES = ["A", "B", "C"]
DEFAULT_N_VALUES = [1, 3, 5, 10, 20]
DEFAULT_THETA = 0.5
DEFAULT_SCENARIOS = ["R10", "R1", "R0.1"]
DEFAULT_PPS = 200


# ══════════════════════════════════════════════════════════════
#  Utilities
# ══════════════════════════════════════════════════════════════

def read_manifest() -> List[Dict]:
    """读取截断 PCAP 的 manifest.csv"""
    rows = []
    if MANIFEST.exists():
        with open(MANIFEST, newline="") as f:
            for r in csv.DictReader(f):
                r["flows"] = int(r["flows"])
                r["packets"] = int(r["packets"])
                r["size_mb"] = float(r["size_mb"])
                rows.append(r)
    return rows


def get_pcaps_by_category(category: str) -> List[Path]:
    """获取某类别下的截断 PCAP 路径列表"""
    d = TRUNCATED / category
    if not d.exists():
        return []
    return sorted(d.glob("**/*.pcap"))


def wait_and_shutdown(det):
    """轮询 flow_log 直到不再增长，再优雅关闭 detector"""
    flow_log = LOGS / "flow_log.jsonl"
    stable = 0
    last_n = -1
    for _ in range(120):  # 最多等 120 秒
        time.sleep(1)
        if flow_log.exists():
            n = int(subprocess.check_output(["wc", "-l", str(flow_log)]).split()[0])
            if n == last_n and n > 0:
                stable += 1
                if stable >= 3:
                    break
            else:
                stable = 0
            last_n = n
    detector_down()
    try:
        det.wait(timeout=10)
    except subprocess.TimeoutExpired:
        det.kill()


def detector_down():
    """停止 detector 容器中的 python3 进程"""
    subprocess.run(
        ["docker", "compose", "exec", "-T", "detector",
         "pkill", "-INT", "-f", "main.py"],
        cwd=str(P), capture_output=True, timeout=10
    )
    time.sleep(2)


def detector_up(strategy: str, N: int, theta: float, mode: str = "offline",
                pcap: str = None) -> subprocess.Popen:
    """启动 detector，等待就绪后返回 Popen 对象"""
    # 清理旧状态
    for lf in [LOGS / "packet_log.jsonl", LOGS / "flow_log.jsonl",
               LOGS / "system_log.jsonl", LOGS / ".detector_ready"]:
        if lf.exists():
            lf.unlink()

    # 写入配置
    cfg = yaml.safe_load(open(CONFIG))
    cfg["alarm"]["strategy"] = strategy
    cfg["alarm"]["N"] = N
    cfg["alarm"]["theta"] = theta
    yaml.dump(cfg, open(CONFIG, "w"))

    # 构建命令
    cmd = ["docker", "compose", "exec", "-T", "detector",
           "python3", "/app/main.py", "--mode", mode, "--interface", "eth0"]
    if mode == "offline" and pcap:
        cmd += ["--pcap", pcap]

    det = subprocess.Popen(cmd, cwd=str(P),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 等待 ready
    for _ in range(120):
        if (LOGS / ".detector_ready").exists():
            break
        time.sleep(0.5)
    time.sleep(2)
    return det


def replay_live(pcap_list, pps=200):
    """tcpreplay 回放 PCAP（字符串或列表均可）"""
    if isinstance(pcap_list, str):
        pcap_list = [pcap_list]
    t0 = time.time()
    cmd = ["docker", "compose", "exec", "-T", "replay",
           "tcpreplay", "--intf1=eth0", f"--pps={pps}"]
    for p in pcap_list:
        cmd.append(f"/pcaps/{p}")
    result = subprocess.run(cmd, cwd=str(P), capture_output=True,
                            text=True, timeout=7200)
    elapsed = time.time() - t0
    return result.stdout, result.stderr, elapsed


def parse_flow_log() -> List[Dict]:
    """读取 flow_log.jsonl，返回流列表"""
    fl = LOGS / "flow_log.jsonl"
    if not fl.exists():
        return []
    return [json.loads(l) for l in open(str(fl)).readlines() if l.strip()]


def compute_metrics(flows: List[Dict], mining_expected: int = 0) -> Dict:
    """从流列表计算 TP/TN/FP/FN/Precision/Recall/F1"""
    total = len(flows)
    alarmed = sum(1 for f in flows if f.get("alarmed"))
    tp = min(alarmed, mining_expected) if mining_expected > 0 else alarmed
    fp = max(0, alarmed - mining_expected) if mining_expected > 0 else 0
    fn = max(0, mining_expected - alarmed) if mining_expected > 0 else 0
    tn = max(0, total - alarmed - fn)

    pr = tp / alarmed if alarmed > 0 else 0.0
    rc = tp / mining_expected if mining_expected > 0 else (tp / total if total > 0 else 0.0)
    f1 = 2 * pr * rc / (pr + rc) if (pr + rc) > 0 else 0.0
    fp_per_1k = round(fp * 1000 / max(total, 1), 1)

    # TTD / BTD
    ttds = []
    btds = []
    for f in flows:
        if f.get("alarmed"):
            ttds.append((f["alarm_time"] - f["first_seen"]) * 1000)
            btds.append(sum(
                p.get("packet_len", 0)
                for p in f.get("packets", [])[:f.get("alarm_packet", 0) + 1]
            ))

    return {
        "total_flows": total, "alarmed": alarmed,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(pr, 4), "recall": round(rc, 4), "f1": round(f1, 4),
        "fp_per_1k": fp_per_1k,
        "mean_ttd": round(sum(ttds) / len(ttds), 2) if ttds else -1,
        "p50_ttd": round(sorted(ttds)[len(ttds)//2], 2) if ttds else -1,
        "p95_ttd": round(sorted(ttds)[int(len(ttds)*0.95)], 2) if ttds else -1,
        "mean_btd": round(sum(btds) / len(btds), 2) if btds else -1,
        "p50_btd": round(sorted(btds)[len(btds)//2], 2) if btds else -1,
    }


def save_csv(path: Path, rows: List[Dict], fieldnames: List[str]):
    """写入 CSV 并强制刷盘"""
    existed = path.exists()
    with open(path, "a" if existed else "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if not existed:
            w.writeheader()
        for row in rows:
            w.writerow(row)
        f.flush()
        os.fsync(f.fileno())


# ══════════════════════════════════════════════════════════════
#  Experiment 0: Offline Consistency
# ══════════════════════════════════════════════════════════════

def run_exp0(pcap_path: str, pps: int = 200, **_):
    """离线/在线一致性: 同一 PCAP 分别离线推理和 LIVE 重放，逐包对比预测结果"""
    pcap_full = (P / "pcaps" / pcap_path).resolve()
    if not pcap_full.exists():
        print(f"[ERROR] PCAP not found: {pcap_full}")
        return

    print(f"\n{'='*60}")
    print(f"Experiment 0: Offline vs Live Consistency")
    print(f"  PCAP: {pcap_path}")
    print(f"{'='*60}")

    # ── Step 1: 离线推理 ──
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

    # ── Step 2: 在线重放 ──
    print("\n[2/3] Live replay mode...")
    detector_down()
    det = detector_up("A", 1, 0.5, mode="live")
    # replay (miner_submit 这种大文件用 pps 控制)
    stdout, stderr, elapsed = replay_live(pcap_path, pps=pps)
    wait_and_shutdown(det)

    live_log = LOGS / "packet_log.jsonl"
    if not live_log.exists():
        print("[ERROR] Live produced no packet_log.jsonl")
        return
    live_packets = [json.loads(l) for l in open(str(live_log)).readlines() if l.strip()]
    print(f"  Live:    {len(live_packets)} packets")

    # ── Step 3: 逐包对比 (按 flow_id + packet_index 匹配) ──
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

    # 写入 T9 一致性报告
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


# ══════════════════════════════════════════════════════════════
#  Experiment 1: Prefix Strategy Comparison
# ══════════════════════════════════════════════════════════════

def run_exp1(strategies: List[str], N_values: List[int],
             theta: float = DEFAULT_THETA, **_):
    """前N包 × 策略交叉实验"""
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

    # 读取已完成的组合（断点续跑）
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
                    continue  # 断点续跑
        pcap_rel = f"truncated/mining/{pcap_info['filename']}"
        mining_flows = pcap_info["flows"]

        for strat in strategies:
            for n_val in N_values:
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

                # 立即写入 T3
                save_csv(t3_path, [{
                    "strategy": strat, "N": n_val, "theta": theta,
                    "pcap": pcap_info["filename"], "subtype": "mining",
                    "n_flows": m["total_flows"],
                    "tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "tn": m["tn"],
                    "precision": m["precision"], "recall": m["recall"],
                    "f1": m["f1"],
                }], t3_fields)

                # 立即写入 T4
                save_csv(t4_path, [{
                    "strategy": strat, "N": n_val, "theta": theta,
                    "pcap": pcap_info["filename"],
                    "mean_ttd": m["mean_ttd"], "p50_ttd": m["p50_ttd"],
                    "p95_ttd": m["p95_ttd"],
                    "mean_btd": m["mean_btd"], "p50_btd": m["p50_btd"],
                }], t4_fields)

                print(f"    alarms={m['alarmed']} P={m['precision']:.3f} "
                      f"R={m['recall']:.3f} F1={m['f1']:.3f}")

    print(f"\n✓ T3: {t3_path} ({sum(1 for _ in open(str(t3_path))) - 1} rows)")
    print(f"✓ T4: {t4_path} ({sum(1 for _ in open(str(t4_path))) - 1} rows)")


# ══════════════════════════════════════════════════════════════
#  Experiment 2: Mixed Ratio (Prevalence)
# ══════════════════════════════════════════════════════════════

def run_exp2(scenarios: List[str], pps: int = DEFAULT_PPS, **_):
    """混合比例实验: 从截断PCAP按比例选文件+截断大文件, LIVE回放"""
    from scapy.all import IP, TCP, UDP, wrpcap
    from scapy.utils import PcapReader

    manifest = read_manifest()
    mining_files = sorted([r for r in manifest if r["category"] == "mining"],
                          key=lambda r: r["filename"])
    benign_files = sorted([r for r in manifest if r["category"] == "benign"],
                          key=lambda r: r["filename"])

    SCENARIO_SPEC = {
        "R10":  {"mining": 100, "ratio": 0.10},
        "R1":   {"mining": 100, "ratio": 0.01},
        "R0.1": {"mining": 30,  "ratio": 0.001},
    }

    print(f"\n{'='*60}")
    print(f"Experiment 2: Mixed Ratio (Prevalence)")
    print(f"  Scenarios: {scenarios}")
    print(f"  PPS:       {pps}")
    print(f"{'='*60}")

    def pick_and_truncate(file_list, need_flows, temp_dir):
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
                            if IP not in p: continue
                            s, d = p[IP].src, p[IP].dst; pr = p[IP].proto
                            sp = dp = 0
                            if TCP in p: sp, dp = p[TCP].sport, p[TCP].dport
                            elif UDP in p: sp, dp = p[UDP].sport, p[UDP].dport
                            if s < d or (s == d and sp < dp):
                                key = f"{s}:{d}:{sp}:{dp}:{pr}"
                            else:
                                key = f"{d}:{s}:{dp}:{sp}:{pr}"
                            flows_seen.add(key)
                            if len(flows_seen) > shortage: break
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


# ══════════════════════════════════════════════════════════════
#  Experiment 3: Network Conditions
# ══════════════════════════════════════════════════════════════

NETEM_SPEC = {
    "N0": None,                          # 无注入
    "N1": "delay 50ms loss 0.1%",        # 轻度延迟 + 低丢包
    "N2": "delay 100ms 10ms loss 1%",    # 中度延迟 + 1% 丢包
}


def apply_netem(container: str, condition: str):
    """在容器接口上应用 tc netem"""
    spec = NETEM_SPEC.get(condition)
    if spec is None:
        # N0: 清除已有规则
        subprocess.run(
            ["docker", "compose", "exec", "-T", container,
             "tc", "qdisc", "del", "dev", "eth0", "root"],
            cwd=str(P), capture_output=True, timeout=10
        )
        return

    # 先清除再添加
    subprocess.run(
        ["docker", "compose", "exec", "-T", container,
         "tc", "qdisc", "del", "dev", "eth0", "root"],
        cwd=str(P), capture_output=True, timeout=10
    )
    subprocess.run(
        ["docker", "compose", "exec", "-T", container,
         "tc", "qdisc", "add", "dev", "eth0", "root", "netem"] + spec.split(),
        cwd=str(P), capture_output=True, timeout=10, check=True
    )


def verify_netem(condition: str) -> Dict:
    """用 ping 验证实际延迟和丢包，返回 {delay_ms, loss_pct}"""
    if condition == "N0":
        return {"delay_ms": 0, "loss_pct": 0}
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "replay",
         "ping", "-c", "20", "-q", "192.168.100.10"],
        cwd=str(P), capture_output=True, text=True, timeout=30
    )
    # 解析 ping -q 输出
    actual_delay, actual_loss = 0.0, 0.0
    for line in result.stdout.split("\n"):
        if "avg" in line:
            # rtt min/avg/max/mdev = 0.123/0.456/0.789/0.123 ms
            parts = line.split("/")
            if len(parts) >= 5:
                actual_delay = float(parts[4])
        if "loss" in line:
            # 20 packets transmitted, 20 received, 0% packet loss
            pct = line.split("%")[0].split()[-1]
            actual_loss = float(pct)
    return {"delay_ms": actual_delay, "loss_pct": actual_loss}


def run_exp3(conditions: List[str], pcap_name: str = None, **_):
    """网络条件实验"""
    manifest = read_manifest()
    mining_pcaps = [r for r in manifest if r["category"] == "mining"]

    # 选一个挖矿 PCAP 作为统一测试 PCAP
    if pcap_name:
        test_pcap = f"truncated/mining/{pcap_name}"
    else:
        # 默认选 miner_submit (最大的那个)
        test_pcap = "exp2/R10.pcap"

    print(f"\n{'='*60}")
    print(f"Experiment 3: Network Conditions")
    print(f"  PCAP: {test_pcap}")
    print(f"  Conditions: {conditions}")
    print(f"{'='*60}")

    t6_rows = []

    for cond in conditions:
        print(f"\n--- {cond}: {NETEM_SPEC.get(cond, 'no injection')} ---")

        apply_netem("replay", cond)
        time.sleep(1)

        # 验证
        actual = verify_netem(cond)
        print(f"  Actual: delay={actual['delay_ms']}ms loss={actual['loss_pct']}%")

        # Live replay with batch mode
        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")

        stdout, stderr, elapsed = replay_live(test_pcap, pps=200)
        time.sleep(10)
        detector_down()
        try:
            det.wait(timeout=5)
        except:
            det.kill()

        flows = parse_flow_log()
        m = compute_metrics(flows)

        t6_rows.append({
            "condition": cond,
            "target_delay": NETEM_SPEC.get(cond, "none"),
            "actual_delay": actual["delay_ms"],
            "actual_loss": actual["loss_pct"],
            "f1": m["f1"],
            "ttd_p95": m["p95_ttd"],
            "total_flows": m["total_flows"],
            "alarmed": m["alarmed"],
        })

        print(f"  => flows={m['total_flows']} alarmed={m['alarmed']} "
              f"F1={m['f1']:.3f} TTD_p95={m['p95_ttd']}ms")

    # 恢复 N0
    apply_netem("replay", "N0")

    save_csv(RESULTS / "T6_network_conditions.csv", t6_rows, [
        "condition", "target_delay", "actual_delay", "actual_loss",
        "f1", "ttd_p95", "total_flows", "alarmed",
    ])
    print(f"\n✓ T6: {RESULTS / 'T6_network_conditions.csv'}")


# ══════════════════════════════════════════════════════════════
#  Experiment 4: Stress Test
# ══════════════════════════════════════════════════════════════

def run_exp4(pps_values: List[int], instance: str = "S1", **_):
    """压力测试: 不同 pps 下的 detector 吞吐上限"""
    print(f"\n{'='*60}")
    print(f"Experiment 4: Stress Test")
    print(f"  Instance: {instance}")
    print(f"  PPS values: {pps_values}")
    print(f"{'='*60}")

    # 选一个小 PCAP，循环回放
    test_pcap = "truncated/mining/miner_submit.pcap"
    t7_rows = []
    t8_rows = []

    for pps in pps_values:
        print(f"\n--- {pps} pps ---")

        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")

        # 循环回放: replay 3 次或至少 5 分钟
        loops = max(3, int((5 * 60) / (10000 / pps)))  # rough loop count
        print(f"  Looping {loops}x at {pps} pps...")

        t0 = time.time()
        for loop in range(loops):
            replay_live(test_pcap, pps=pps)
        elapsed = time.time() - t0

        wait_and_shutdown(det)

        # 读系统日志获取性能指标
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
    print(f"\n✓ T7: {RESULTS / 'T7_instance_performance.csv'}")


# ══════════════════════════════════════════════════════════════
#  Main CLI
# ══════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Plan3 统一实验入口",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python3 scripts/run_experiment.py exp0 --pcap pcaps/mining/miner_submit.pcap
  python3 scripts/run_experiment.py exp1 --strategies A,B --N-values 1,3,5
  python3 scripts/run_experiment.py exp2 --scenarios R10,R1 --pps 200
  python3 scripts/run_experiment.py exp3 --conditions N0,N1
  python3 scripts/run_experiment.py exp4 --pps 1000,5000,10000
        """,
    )
    sub = parser.add_subparsers(dest="experiment", help="实验编号")

    # exp0
    p0 = sub.add_parser("exp0", help="离线一致性验证")
    p0.add_argument("--pcap", required=True, help="PCAP 文件路径")

    # exp1
    p1 = sub.add_parser("exp1", help="前N包策略比较")
    p1.add_argument("--strategies", default="A,B,C", help="策略列表 (default: A,B,C)")
    p1.add_argument("--N-values", default="1,3,5,10,20", help="N 值列表 (default: 1,3,5,10,20)")
    p1.add_argument("--theta", type=float, default=0.5, help="置信度阈值 (default: 0.5)")

    # exp2
    p2 = sub.add_parser("exp2", help="混合比例实验")
    p2.add_argument("--scenarios", default="R10,R1,R0.1", help="场景 (default: R10,R1,R0.1)")
    p2.add_argument("--pps", type=int, default=30, help="回放速率 pps (default: 30)")

    # exp3
    p3 = sub.add_parser("exp3", help="网络条件实验")
    p3.add_argument("--conditions", default="N0,N1,N2", help="网络条件 (default: N0,N1,N2)")
    p3.add_argument("--pcap", default=None, help="统一使用的 PCAP 名")

    # exp4
    p4 = sub.add_parser("exp4", help="压力测试")
    p4.add_argument("--pps", default="1000,5000,10000,20000", help="pps 列表")
    p4.add_argument("--instance", default="S1", choices=["S1", "S2"], help="实例 (S1/S2)")

    args = parser.parse_args()

    if not args.experiment:
        parser.print_help()
        return

    # 确保 Docker 运行
    result = subprocess.run(
        ["docker", "compose", "ps", "--format", "{{.Name}}"],
        cwd=str(P), capture_output=True, text=True
    )
    if "detector" not in result.stdout:
        print("Starting Docker Compose...")
        subprocess.run(["docker", "compose", "up", "-d"], cwd=str(P), check=True)
        time.sleep(3)

    # Parse parameters
    kwargs = vars(args).copy()
    kwargs.pop("experiment")

    if "strategies" in kwargs and isinstance(kwargs["strategies"], str):
        kwargs["strategies"] = [s.strip() for s in kwargs["strategies"].split(",")]
    if "N_values" in kwargs and isinstance(kwargs["N_values"], str):
        kwargs["N_values"] = [int(n) for n in kwargs["N_values"].split(",")]
    if "scenarios" in kwargs and isinstance(kwargs["scenarios"], str):
        kwargs["scenarios"] = [s.strip() for s in kwargs["scenarios"].split(",")]
    if "conditions" in kwargs and isinstance(kwargs["conditions"], str):
        kwargs["conditions"] = [c.strip() for c in kwargs["conditions"].split(",")]
    if "pps" in kwargs and isinstance(kwargs["pps"], str):
        kwargs["pps"] = [int(p) for p in kwargs["pps"].split(",")]
    if "pps_values" in kwargs and isinstance(kwargs["pps_values"], str):
        kwargs["pps_values"] = [int(p) for p in kwargs["pps_values"].split(",")]

    # Dispatch
    dispatch = {
        "exp0": run_exp0,
        "exp1": run_exp1,
        "exp2": run_exp2,
        "exp3": run_exp3,
        "exp4": run_exp4,
    }

    fn = dispatch[args.experiment]
    fn(**kwargs)


if __name__ == "__main__":
    main()
