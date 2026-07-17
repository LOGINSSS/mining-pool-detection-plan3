#!/usr/bin/env python3
"""最终验证：策略 A/N=1，全部 6 PCAP 真实时序 LIVE 重放"""
import subprocess, json, yaml, time, csv
from pathlib import Path

P = Path("/home/ubuntu/mining-pool-detection-plan3")
CONFIG = P / "configs/detector_config.yaml"
RESULTS = P / "results_tables"
LOGS = P / "logs"

# PID 锁：防止重复启动
LOCK = P / ".verify_lock"
import os
if LOCK.exists():
    old_pid = LOCK.read_text().strip()
    try: os.kill(int(old_pid), 0)  # 检查进程是否存在
    except: pass
    else: raise SystemExit(f"Already running (PID {old_pid}). Remove {LOCK} if stale.")
LOCK.write_text(str(os.getpid()))
import atexit
atexit.register(lambda: LOCK.unlink() if LOCK.exists() else None)

RESULTS.mkdir(parents=True, exist_ok=True)

PCAPS = [
    ("mining/miner_submit.pcap", "MINING", "BTC"),
    ("mining/ETC2.pcap", "MINING", "ETC"),
    ("mining/xmr2_1.pcap", "MINING", "XMR"),
    ("mining/xmr2_2.pcap", "MINING", "XMR"),
    ("benign/ISCX/NonVPN-PCAPs-01/facebook_audio1a.pcap", "BENIGN", "Streaming"),
    ("benign/ISCX/NonVPN-PCAPs-01/facebook_audio2a.pcap", "BENIGN", "Streaming"),
]

# 固定策略 A/N=1/θ=0.5
cfg = yaml.safe_load(open(CONFIG))
cfg["alarm"]["strategy"] = "A"
cfg["alarm"]["N"] = 1
cfg["alarm"]["theta"] = 0.5
yaml.dump(cfg, open(CONFIG, "w"))

T3 = RESULTS / "T3_final_verification.csv"
TF = ["pcap","truth","n_flows","tp","fp","fn","tn","precision","recall","f1","mean_ttd","p50_ttd"]
with open(T3, "w", newline="") as f:
    csv.DictWriter(f, fieldnames=TF).writeheader()

for pcap_path, truth, subtype in PCAPS:
    full = P / "pcaps" / pcap_path
    if not full.exists():
        continue
    name = pcap_path.split("/")[-1]
    mb = full.stat().st_size / 1e6

    # 清理
    for lf in [LOGS/"packet_log.jsonl", LOGS/"flow_log.jsonl"]:
        if lf.exists(): lf.unlink()
    ready = P / "logs" / ".detector_ready"
    if ready.exists(): ready.unlink()

    # 启动 detector
    det = subprocess.Popen(
        ["docker","compose","exec","-T","detector","python3","/app/main.py",
         "--mode","live","--interface","eth0"],
        cwd=str(P), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # 等待 ready
    for _ in range(120):
        if ready.exists():
            break
        time.sleep(0.5)

    # 重放（真实时序）
    print(f"{name} ({mb:.0f}MB) replaying...")
    timeout = max(60, int(mb * 20))
    try:
        subprocess.run(
            ["docker","compose","exec","-T","replay","tcpreplay",
             "--intf1=eth0","--multiplier=1.0",f"/pcaps/{pcap_path}"],
            cwd=str(P), capture_output=True, timeout=timeout
        )
    except:
        pass

    # 等待处理 + 优雅关闭
    time.sleep(5)
    subprocess.run(
        ["docker","compose","exec","-T","detector","pkill","-INT","-f","main.py"],
        cwd=str(P), capture_output=True, timeout=10
    )
    time.sleep(3)
    try: det.wait(timeout=5)
    except: det.kill()

    # 解析
    fl = LOGS / "flow_log.jsonl"
    flows = []
    if fl.exists():
        flows = [json.loads(l) for l in open(str(fl)).readlines() if l.strip()]

    tp = sum(1 for f in flows if f.get("alarmed") and truth=="MINING")
    fp = sum(1 for f in flows if f.get("alarmed") and truth=="BENIGN")
    fn = sum(1 for f in flows if not f.get("alarmed") and truth=="MINING")
    tn = sum(1 for f in flows if not f.get("alarmed") and truth=="BENIGN")
    pr = tp/(tp+fp) if (tp+fp)>0 else 0
    rc = tp/(tp+fn) if (tp+fn)>0 else 0
    f1 = 2*pr*rc/(pr+rc) if (pr+rc)>0 else 0
    ttds = [f.get("ttd_ms",0) for f in flows if f.get("alarmed") and truth=="MINING" and f.get("ttd_ms",0)>0]

    row = {"pcap":name,"truth":truth,"n_flows":tp+fp+tn+fn,"tp":tp,"fp":fp,"fn":fn,"tn":tn,
           "precision":round(pr,4),"recall":round(rc,4),"f1":round(f1,4),
           "mean_ttd":round(sum(ttds)/len(ttds),1) if ttds else -1,
           "p50_ttd":round(sorted(ttds)[len(ttds)//2],1) if ttds else -1}
    with open(T3, "a", newline="") as f:
        csv.DictWriter(f, fieldnames=TF).writerow(row)

    print(f"  => flows={tp+fp+tn+fn} tp={tp} fp={fp} fn={fn} f1={f1:.4f}")

print(f"\nDone! {T3}")
