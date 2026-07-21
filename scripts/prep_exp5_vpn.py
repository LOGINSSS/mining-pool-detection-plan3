#!/usr/bin/env python3
"""
实验五前置：OpenVPN 隧道伪装矿流为良性

原理: tcpreplay 矿流 → OpenVPN 加密隧道 → 抓外层包
模型视角: raw[46:] 从 Stratum 明文变为加密随机字节 → 无法检测

前置: sudo apt install -y openvpn easy-rsa
"""
import subprocess, sys, time, os
from pathlib import Path

P = Path(os.environ.get("PLAN3_ROOT", "/home/ubuntu/mining-pool-detection-plan3"))
VPN_DIR = P / "ovpn"
OUT_DIR = P / "pcaps" / "exp5"
OUT_DIR.mkdir(parents=True, exist_ok=True)

def run(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def setup_openvpn():
    """一键配置 OpenVPN CA/证书"""
    VPN_DIR.mkdir(exist_ok=True)
    pki = VPN_DIR / "pki"

    if (pki / "ca.crt").exists():
        print("VPN already configured")
        return

    # Debian easy-rsa: 直接在当前目录运行
    cwd = str(VPN_DIR)
    env = {**os.environ, "EASYRSA_BATCH": "1", "EASYRSA_REQ_CN": "plan3-vpn"}

    for cmd in [
        f"cp -r /usr/share/easy-rsa/* {cwd}/",
        f"cd {cwd} && ./easyrsa init-pki",
        f"cd {cwd} && ./easyrsa build-ca nopass",
        f"cd {cwd} && ./easyrsa gen-req server nopass",
        f"cd {cwd} && ./easyrsa sign-req server server",
        f"cd {cwd} && ./easyrsa gen-dh",
        f"cd {cwd} && ./easyrsa gen-req client nopass",
        f"cd {cwd} && ./easyrsa sign-req client client",
    ]:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  WARN: {cmd[:50]}... failed: {r.stderr[-80:]}")
    print("VPN configured")


def start_vpn():
    """启动 OpenVPN server + client，返回 (srv_proc, cli_proc)"""
    # Server
    srv_conf = VPN_DIR / "server.conf"
    srv_conf.write_text(f"""port 1194
proto udp
dev tun
ca {VPN_DIR}/pki/ca.crt
cert {VPN_DIR}/pki/issued/server.crt
key {VPN_DIR}/pki/private/server.key
dh {VPN_DIR}/pki/dh.pem
server 10.8.0.0 255.255.255.0
keepalive 5 30
cipher AES-256-GCM
verb 0
""")

    # Client
    cli_conf = VPN_DIR / "client.conf"
    cli_conf.write_text(f"""client
dev tun
proto udp
remote 127.0.0.1 1194
nobind
cipher AES-256-GCM
verb 0
ca {VPN_DIR}/pki/ca.crt
cert {VPN_DIR}/pki/issued/client.crt
key {VPN_DIR}/pki/private/client.key
""")

    print("Starting OpenVPN server...")
    srv = subprocess.Popen(["openvpn", "--config", str(srv_conf)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)

    # 等待 tun0 出现
    for _ in range(10):
        if Path("/sys/class/net/tun0").exists():
            break
        time.sleep(1)
    print("tun0 ready")

    print("Starting OpenVPN client...")
    cli = subprocess.Popen(["openvpn", "--config", str(cli_conf)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)

    # 验证连通性
    r = run(["ping", "-c", "1", "-W", "3", "10.8.0.1"])
    if r.returncode == 0:
        print("VPN tunnel UP")
    else:
        print("VPN tunnel may not be ready, continuing...")

    return srv, cli


def stop_vpn(srv, cli):
    cli.terminate(); srv.terminate(); time.sleep(2)


def capture_one(pcap_in: Path, pcap_out: Path):
    print(f"\n  {pcap_in.name} -> {pcap_out.name}")

    srv, cli = start_vpn()

    # 抓 tun0 外层包
    tcpdump = subprocess.Popen(
        ["tcpdump", "-i", "tun0", "-w", str(pcap_out), "-nn", "-U"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(1)

    # replay 到 VPN client 内层：先加路由
    subprocess.run(["ip", "route", "add", "10.8.0.0/24", "dev", "tun0"],
                   capture_output=True)
    print(f"  replaying {pcap_in.stat().st_size//1024}KB...")
    r = run(["tcpreplay", "--intf1=tun0", "--pps=500", str(pcap_in)], timeout=120)
    print(f"  packets: {r.stdout.strip().split(chr(10))[0] if r.stdout else '?'}")

    time.sleep(3)
    tcpdump.terminate()
    stop_vpn(srv, cli)

    if pcap_out.stat().st_size < 100:
        print(f"  WARN: {pcap_out.name} is too small ({pcap_out.stat().st_size} bytes)")
    else:
        mb = round(pcap_out.stat().st_size / (1024*1024), 1)
        print(f"  Done: {pcap_out.name} ({mb} MB)")


def main():
    setup_openvpn()

    mining_pcaps = sorted((P / "pcaps" / "mining").glob("*.pcap"))
    print(f"Found {len(mining_pcaps)} mining PCAPs")

    vpn_files = []
    for pcap_in in mining_pcaps:
        pcap_out = OUT_DIR / f"vpn_{pcap_in.name}"
        if pcap_out.exists():
            print(f"  [skip] {pcap_out.name}")
        else:
            try:
                capture_one(pcap_in, pcap_out)
            except Exception as e:
                print(f"  ERROR: {e}")
                continue
        if pcap_out.stat().st_size > 100:
            vpn_files.append(pcap_out)

    # 合并
    if len(vpn_files) > 1:
        merged = OUT_DIR / "vpn_mining_merged.pcap"
        subprocess.run(
            ["mergecap", "-F", "pcap", "-w", str(merged)] + [str(p) for p in vpn_files],
            check=True, capture_output=True
        )
        print(f"\nMerged: {merged} ({round(merged.stat().st_size/1024/1024,1)} MB)")
    print(f"\nDone. {len(vpn_files)} VPN-wrapped PCAPs in {OUT_DIR}")


if __name__ == "__main__":
    main()
