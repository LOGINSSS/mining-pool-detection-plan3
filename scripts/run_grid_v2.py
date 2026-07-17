#!/usr/bin/env python3
"""D7-D10 Grid V2: 增量写入CSV，支持断点续跑"""
import subprocess, json, yaml, time, csv, sys
from pathlib import Path

P = Path("/home/ubuntu/mining-pool-detection-plan3")
CONFIG = P / "configs/detector_config.yaml"
RESULTS = P / "results_tables"
LOGS = P / "logs"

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
RESULTS.mkdir(parents=True, exist_ok=True)

T3 = RESULTS / "T3_prefix_strategy.csv"
T4 = RESULTS / "T4_detection_delay.csv"
TF = ["run","strategy","N","theta","pcap","truth","subtype","n_flows","tp","fp","fn","tn","precision","recall","f1","mean_ttd","p50_ttd","p95_ttd","mean_btd","p50_btd"]
T4F = ["strategy","N","pcap","truth","mean_ttd","p50_ttd","p95_ttd","mean_btd","p50_btd"]

# 读已完成
done = set()
if T3.exists():
    for r in csv.DictReader(open(T3)):
        done.add((r["strategy"], int(r["N"])))
    print(f"Resuming: {len(done)} combos already done")
else:
    csv.DictWriter(open(T3,"w"), fieldnames=TF).writeheader()
    csv.DictWriter(open(T4,"w"), fieldnames=T4F, extrasaction="ignore").writeheader()

run_id = 0
for strategy in STRATEGIES:
    for N in N_VALUES:
        run_id += 1
        if (strategy, N) in done:
            print(f"SKIP [{run_id}/15] {strategy} N={N}")
            continue

        print(f"[{run_id}/15] {strategy} N={N}")
        cfg = yaml.safe_load(open(CONFIG))
        cfg["alarm"]["strategy"] = strategy
        cfg["alarm"]["N"] = N
        cfg["alarm"]["theta"] = THETA
        yaml.dump(cfg, open(CONFIG, "w"))

        for pcap_path, truth, subtype in PCAPS:
            full = P / "pcaps" / pcap_path
            if not full.exists():
                continue
            name = pcap_path.split("/")[-1]

            for lf in [LOGS/"packet_log.jsonl", LOGS/"flow_log.jsonl"]:
                if lf.exists(): lf.unlink()

            det = subprocess.Popen(
                ["docker","compose","exec","-T","detector","python3","/app/main.py","--mode","live","--interface","eth0"],
                cwd=str(P), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            # 等待 detector ready 标记文件
            ready_file = P / "logs" / ".detector_ready"
            if ready_file.exists():
                ready_file.unlink()
            for _ in range(120):  # 最多等 60 秒
                if ready_file.exists():
                    break
                time.sleep(0.5)
            else:
                print("  WARN: detector not ready after 60s, proceeding anyway")

            size_mb = full.stat().st_size / 1e6
            timeout = max(60, int(size_mb * 10))
            try:
                subprocess.run(
                    ["docker","compose","exec","-T","replay","tcpreplay","--intf1=eth0","--multiplier=1.0",f"/pcaps/{pcap_path}"],
                    cwd=str(P), capture_output=True, timeout=timeout
                )
            except:
                pass

            time.sleep(8)
            subprocess.run(
                ["docker","compose","exec","-T","detector","pkill","-INT","-f","main.py"],
                cwd=str(P), capture_output=True, timeout=10
            )
            time.sleep(3)
            try: det.wait(timeout=5)
            except: det.kill()

            fl = LOGS / "flow_log.jsonl"
            flows = []
            if fl.exists():
                flows = [json.loads(l) for l in open(str(fl)).readlines() if l.strip()]

            tp = sum(1 for f in flows if f.get("alarmed") and truth=="MINING")
            fp = sum(1 for f in flows if f.get("alarmed") and truth=="BENIGN")
            fn = sum(1 for f in flows if not f.get("alarmed") and truth=="MINING")
            tn = sum(1 for f in flows if not f.get("alarmed") and truth=="BENIGN")
            ttds = [f.get("ttd_ms",0) for f in flows if f.get("alarmed") and truth=="MINING" and f.get("ttd_ms",0)>0]
            btds = [f.get("btd_bytes",0) for f in flows if f.get("alarmed") and truth=="MINING" and f.get("btd_bytes",0)>0]

            pr = tp/(tp+fp) if (tp+fp)>0 else 0
            rc = tp/(tp+fn) if (tp+fn)>0 else 0
            f1 = 2*pr*rc/(pr+rc) if (pr+rc)>0 else 0

            row = {
                "run":run_id,"strategy":strategy,"N":N,"theta":THETA,"pcap":name,"truth":truth,"subtype":subtype,
                "n_flows":tp+fp+tn+fn,"tp":tp,"fp":fp,"fn":fn,"tn":tn,
                "precision":round(pr,4),"recall":round(rc,4),"f1":round(f1,4),
                "mean_ttd":round(sum(ttds)/len(ttds),1) if ttds else -1,
                "p50_ttd":round(sorted(ttds)[len(ttds)//2],1) if ttds else -1,
                "p95_ttd":round(sorted(ttds)[min(int(len(ttds)*0.95),len(ttds)-1)],1) if len(ttds)>=3 else (-1 if not ttds else round(sorted(ttds)[-1],1)),
                "mean_btd":round(sum(btds)/len(btds),1) if btds else -1,
                "p50_btd":round(sorted(btds)[len(btds)//2],1) if btds else -1,
            }
            with open(T3, "a") as f: csv.DictWriter(f, fieldnames=TF).writerow(row)
            with open(T4, "a") as f: csv.DictWriter(f, fieldnames=T4F, extrasaction="ignore").writerow(row)
            print(f"  {name}: flows={tp+fp+tn+fn} tp={tp} fp={fp} fn={fn} f1={f1:.4f}")

print(f"\nDone! T3={T3} T4={T4}")
