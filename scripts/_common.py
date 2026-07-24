#!/usr/bin/env python3
"""
Plan3 实验公共模块
—— 路径配置、Docker 管理、流日志解析、指标计算
"""
import subprocess
import json
import yaml
import time
import csv
import os
from pathlib import Path
from typing import List, Dict

# ── Project paths ───────────────────────────────────────────
P = Path(os.environ.get("PLAN3_ROOT", "/home/ubuntu/mining-pool-detection-plan3"))
CONFIG = P / "configs" / "detector_config.yaml"
TRUNCATED = P / "pcaps" / "truncated"
MANIFEST = TRUNCATED / "manifest.csv"
LOGS = P / "logs"
RESULTS = P / "results_tables"
RESULTS.mkdir(parents=True, exist_ok=True)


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
    for _ in range(120):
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
    for lf in [LOGS / "packet_log.jsonl", LOGS / "flow_log.jsonl",
               LOGS / "system_log.jsonl", LOGS / ".detector_ready"]:
        if lf.exists():
            lf.unlink()

    cfg = yaml.safe_load(open(CONFIG))
    cfg["alarm"]["strategy"] = strategy
    cfg["alarm"]["N"] = N
    cfg["alarm"]["theta"] = theta
    yaml.dump(cfg, open(CONFIG, "w"))

    cmd = ["docker", "compose", "exec", "-T", "detector",
           "python3", "/app/main.py", "--mode", mode, "--interface", "eth0"]
    if mode == "offline" and pcap:
        cmd += ["--pcap", pcap]

    det = subprocess.Popen(cmd, cwd=str(P),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for _ in range(120):
        if (LOGS / ".detector_ready").exists():
            break
        time.sleep(0.5)
    time.sleep(2)
    return det


def replay_live(pcap_list, pps=200):
    """tcpreplay 回放 PCAP, 管道经 tcprewrite 改广播 MAC

    链路: tcprewrite (dst MAC → ff:ff:ff:ff:ff:ff) | tcpreplay
    广播 MAC 确保 Linux bridge 始终泛洪, 不受 MAC learning 影响。
    零临时文件 (stdout → stdin pipe)。
    """
    if isinstance(pcap_list, str):
        pcap_list = [pcap_list]
    t0 = time.time()

    # 每个 PCAP: tcprewrite -o - | tcpreplay -
    pipelines = []
    for p in pcap_list:
        rewrite = (f"tcprewrite --enet-dmac=ff:ff:ff:ff:ff:ff "
                   f"--enet-smac=00:11:22:33:44:55 "
                   f"-i /pcaps/{p} -o - 2>/dev/null")
        replay = f"tcpreplay --intf1=eth0 --pps={pps} -"
        pipelines.append(f"({rewrite} | {replay})")
    pipe_cmd = " && ".join(pipelines)

    cmd = ["docker", "compose", "exec", "-T", "replay",
           "sh", "-c", pipe_cmd]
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

    ttds, btds = [], []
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
        "p95_btd": round(sorted(btds)[int(len(btds)*0.95)], 2) if btds else -1,
    }


def save_csv(path: Path, rows: List[Dict], fieldnames: List[str]):
    """写入 CSV 并强制刷盘（支持增量追加）"""
    existed = path.exists()
    with open(path, "a" if existed else "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if not existed:
            w.writeheader()
        for row in rows:
            w.writerow(row)
        f.flush()
        os.fsync(f.fileno())
