#!/usr/bin/env python3
"""
实验五：OpenVPN 隧道伪装矿流 + 离线检测验证

原理: tcpreplay 矿流 → OpenVPN 加密 → 只抓 UDP 1194 → 模型无法识别

入口: python3 scripts/run_experiment.py exp5
      或直接: python3 scripts/prep_exp5_vpn.py

产出:
  pcaps/exp5/vpn_*.pcap               — 每个矿流PCAP的VPN加密版本
  pcaps/exp5/vpn_mining_merged.pcap   — 全部合并
  results_tables/T9_exp5_vpn.csv       — 离线检测结果（含单文件+合并文件）
"""
import subprocess, sys, time, os, csv, shutil, signal
from pathlib import Path

P = Path(os.environ.get("PLAN3_ROOT", "/home/ubuntu/mining-pool-detection-plan3"))
OUT_DIR = P / "pcaps" / "exp5"
RESULTS = P / "results_tables"
LOGS_DIR = P / "logs"
OUT_DIR.mkdir(parents=True, exist_ok=True)
RESULTS.mkdir(parents=True, exist_ok=True)

OVPN_DIR = P / "ovpn"
OVPN_DIR.mkdir(exist_ok=True)


def setup_ovpn():
    """每次运行都确保 VPN 配置文件正确（覆盖写入），静态密钥只生成一次"""
    # 静态密钥：不存在才生成
    key_file = OVPN_DIR / "static.key"
    if not key_file.exists():
        subprocess.run(["openvpn", "--genkey", "secret", str(key_file)],
                       check=True, capture_output=True)
        # 确保权限正确
        key_file.chmod(0o600)

    # 每次都重写 conf 文件，确保配置正确
    server_conf = OVPN_DIR / "server.conf"
    server_conf.write_text(f"""proto udp
dev tun
ifconfig 10.8.0.1 10.8.0.2
secret {OVPN_DIR}/static.key
cipher AES-256-CBC
keepalive 5 60
verb 0
""")

    client_conf = OVPN_DIR / "client.conf"
    client_conf.write_text(f"""proto udp
remote 127.0.0.1
lport 0
dev tun
ifconfig 10.8.0.2 10.8.0.1
secret {OVPN_DIR}/static.key
cipher AES-256-CBC
verb 0
""")
    print("[setup] VPN configs written")


def start_vpn():
    """启动 OpenVPN server+client，等待 tun0 就绪，返回是否成功"""
    stop_vpn()
    subprocess.run(["sudo", "modprobe", "tun"], capture_output=True)

    # 启动 server
    subprocess.Popen(
        ["sudo", "openvpn", "--config", str(OVPN_DIR / "server.conf")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    # 等待 server tun0 就绪
    for _ in range(15):
        time.sleep(1)
        if Path("/sys/class/net/tun0").exists():
            break
    else:
        print("[VPN] ERROR: tun0 did not appear", file=sys.stderr)
        return False

    # 启动 client (lport 0 避免与 server 抢占 1194)
    subprocess.Popen(
        ["sudo", "openvpn", "--config", str(OVPN_DIR / "client.conf")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(4)

    # 验证隧道连通
    r = subprocess.run(
        ["ping", "-c", "1", "-W", "3", "10.8.0.1"],
        capture_output=True
    )
    if r.returncode != 0:
        print("[VPN] ERROR: ping 10.8.0.1 failed", file=sys.stderr)
        return False
    return True


def stop_vpn():
    """清理所有 openvpn 进程"""
    subprocess.run(["sudo", "pkill", "-9", "openvpn"], capture_output=True)
    time.sleep(2)


def capture_one(pcap_in: Path, pcap_out: Path) -> bool:
    """将单个 PCAP 通过 VPN 回放，只抓 UDP 1194 加密包"""
    print(f"  {pcap_in.name:30s} -> {pcap_out.name:30s} ...", end=" ", flush=True)

    if not start_vpn():
        print("VPN FAILED")
        stop_vpn()
        return False

    # 清理任何残留进程
    subprocess.run(["sudo", "pkill", "-9", "-f", "tcpdump"], capture_output=True)
    # tcpdump 抓 lo 口（VPN 走 lo 因为 server+client 在同一台机器）
    tcpdump = subprocess.Popen(
        ["sudo", "tcpdump", "-i", "lo", "-w", str(pcap_out),
         "-nn", "-U", "udp port 1194"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(1)

    # 添加路由到 tun0，确保 tcpreplay 的包经过 VPN 隧道
    subprocess.run(
        ["sudo", "ip", "route", "add", "10.8.0.0/24", "dev", "tun0"],
        capture_output=True
    )
    # tcpreplay 通过 tun0 接口回放，包会经过 OpenVPN 加密后变成 UDP 1194
    subprocess.run(
        ["sudo", "tcpreplay", "--intf1=tun0", "--pps=1000", str(pcap_in)],
        capture_output=True, timeout=120
    )
    time.sleep(3)

    # tcpdump 只响应 SIGINT (Ctrl+C)，SIGTERM 杀不死
    # 用 sudo pkill -2 (SIGINT) 确保信号一定送达
    subprocess.run(["sudo", "pkill", "-2", "-f", "tcpdump.*udp port 1194"],
                   capture_output=True)
    try:
        tcpdump.wait(timeout=8)
    except subprocess.TimeoutExpired:
        subprocess.run(["sudo", "pkill", "-9", "-f", "tcpdump.*udp port 1194"],
                       capture_output=True)
        try:
            tcpdump.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    stop_vpn()

    # 报告大小
    size = pcap_out.stat().st_size
    if size < 1000:
        print("EMPTY — no packets captured")
        return False

    mb = round(size / (1024 * 1024), 1)
    pkts = "?"
    r = subprocess.run(["capinfos", str(pcap_out)], capture_output=True, text=True)
    for line in r.stdout.split("\n"):
        if "Number of packets" in line:
            pkts = line.split(":")[-1].strip()
    print(f"{pkts} pkts, {mb} MB")
    return True


def run_detection(pcap_name: str) -> dict:
    """对单个 PCAP 运行离线检测，返回 {flows, alarmed}"""
    # 清理旧日志
    subprocess.run(
        ["docker", "exec", "plan3-detector", "sh", "-c",
         "rm -f /app/logs/flow_log.jsonl"],
        capture_output=True
    )
    # 运行检测
    result = subprocess.run(
        ["docker", "exec", "plan3-detector", "python3",
         "/app/main.py", "--mode", "offline", "--pcap",
         f"/app/pcaps/exp5/{pcap_name}"],
        capture_output=True, text=True, timeout=300
    )
    # 检查是否有错误
    if result.returncode != 0:
        stderr = result.stderr.strip()
        if stderr:
            print(f"    [WARN] detector error: {stderr[:120]}", file=sys.stderr)

    # 读取流日志
    log_file = LOGS_DIR / "flow_log.jsonl"
    flows = 0
    alarmed = 0
    if log_file.exists():
        text = log_file.read_text()
        for line in text.strip().split("\n"):
            if not line.strip():
                continue
            flows += 1
            if '"alarmed":true' in line or '"alarmed": true' in line:
                alarmed += 1
    return {"flows": flows, "alarmed": alarmed}


def cleanup():
    """清理中间文件"""
    stop_vpn()
    # 清理 VPN 日志
    for f in OVPN_DIR.glob("*.log"):
        f.unlink(missing_ok=True)
    # 清理 detector 日志
    for f in LOGS_DIR.glob("*.jsonl"):
        f.unlink(missing_ok=True)
    ready_file = LOGS_DIR / ".detector_ready"
    ready_file.unlink(missing_ok=True)
    print("[cleanup] Intermediate files removed")


def main():
    t_start = time.time()
    print("=" * 60)
    print("Experiment 5: VPN Tunneling Evasion")
    print("=" * 60)

    # ── Step 1: 配置 VPN ──────────────────────────────────────
    print("\n[1/4] Setting up OpenVPN...")
    setup_ovpn()

    # 检查依赖
    for cmd in ["openvpn", "tcpdump", "tcpreplay", "capinfos", "mergecap"]:
        if not shutil.which(cmd):
            print(f"ERROR: {cmd} not found", file=sys.stderr)
            sys.exit(1)

    # ── Step 2: VPN 重放加密 ──────────────────────────────────
    mining_pcaps = sorted((P / "pcaps" / "mining").glob("*.pcap"))
    print(f"\n[2/4] VPN replay: {len(mining_pcaps)} mining PCAPs\n")

    vpn_files = []
    failed = []
    for i, pcap_in in enumerate(mining_pcaps):
        print(f"  [{i+1}/{len(mining_pcaps)}]", end=" ")
        pcap_out = OUT_DIR / f"vpn_{pcap_in.name}"

        # 如果输出已存在且非空，跳过
        if pcap_out.exists() and pcap_out.stat().st_size > 1000:
            mb = round(pcap_out.stat().st_size / (1024 * 1024), 1)
            print(f"SKIP (already exists, {mb} MB)")
            vpn_files.append(pcap_out)
            continue

        ok = capture_one(pcap_in, pcap_out)
        if ok:
            vpn_files.append(pcap_out)
        else:
            failed.append(pcap_in.name)

    if failed:
        print(f"\n  WARNING: {len(failed)} PCAPs failed: {failed}")

    if not vpn_files:
        print("ERROR: No VPN PCAPs generated", file=sys.stderr)
        cleanup()
        sys.exit(1)

    print(f"\n  Generated: {len(vpn_files)} VPN PCAPs in {OUT_DIR}/")

    # ── Step 3: 合并 PCAP ─────────────────────────────────────
    print("\n[3/4] Merging all VPN PCAPs...")
    merged = OUT_DIR / "vpn_mining_merged.pcap"
    cmd = ["mergecap", "-F", "pcap", "-w", str(merged)] + [str(p) for p in vpn_files]
    subprocess.run(cmd, check=True, capture_output=True)
    merged_mb = round(merged.stat().st_size / (1024 * 1024), 1)
    print(f"  Merged: {merged} ({merged_mb} MB)")

    # ── Step 4: 离线检测 ──────────────────────────────────────
    print("\n[4/4] Offline detection (individual + merged)\n")
    t9_rows = []

    detection_targets = vpn_files  # 每个独立文件
    total = len(detection_targets)
    for i, f in enumerate(detection_targets):
        print(f"  [{i+1}/{total}] {f.name:40s} ...", end=" ", flush=True)
        d = run_detection(f.name)
        rate = f"{d['alarmed'] / d['flows'] * 100:.2f}%" if d['flows'] > 0 else "N/A"
        print(f"{d['flows']} flows, {d['alarmed']} alarmed ({rate})")
        t9_rows.append({
            "pcap": f.name,
            "type": "individual",
            "flows": d["flows"],
            "alarmed": d["alarmed"],
            "rate": rate,
        })

    # 合并文件也检测
    print(f"  [merged] {merged.name:40s} ...", end=" ", flush=True)
    d = run_detection(merged.name)
    rate = f"{d['alarmed'] / d['flows'] * 100:.2f}%" if d['flows'] > 0 else "N/A"
    print(f"{d['flows']} flows, {d['alarmed']} alarmed ({rate})")
    t9_rows.append({
        "pcap": merged.name,
        "type": "merged",
        "flows": d["flows"],
        "alarmed": d["alarmed"],
        "rate": rate,
    })

    # ── 写 T9 ─────────────────────────────────────────────────
    t9_path = RESULTS / "T9_exp5_vpn.csv"
    with open(t9_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["pcap", "type", "flows", "alarmed", "rate"])
        w.writeheader()
        w.writerows(t9_rows)
    print(f"\n  Results: {t9_path}")

    # ── 总结 ───────────────────────────────────────────────────
    elapsed = time.time() - t_start
    total_flows = sum(r["flows"] for r in t9_rows)
    total_alarmed = sum(r["alarmed"] for r in t9_rows)
    print(f"\n{'=' * 60}")
    print(f"EXP5 COMPLETE ({elapsed/60:.1f} min)")
    print(f"  VPN PCAPs: {len(vpn_files)} individual + 1 merged")
    print(f"  Total flows detected: {total_flows}")
    print(f"  Total alarmed: {total_alarmed}")
    print(f"  Results: {t9_path}")
    print(f"  PCAPs:   {OUT_DIR}/")
    print(f"{'=' * 60}")

    # ── Cleanup ───────────────────────────────────────────────
    cleanup()


if __name__ == "__main__":
    main()
