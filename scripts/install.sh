#!/bin/bash
# ============================================================
# Plan3 D2: 云端环境安装脚本
# 目标: S1/S2 云实例 (Ubuntu 22.04/24.04)
# 用途: 一键安装所有实验依赖
# ============================================================
set -euo pipefail

# AutoDL / root 环境不需要 sudo
if [ "$(id -u)" = "0" ]; then
    SUDO=""
else
    SUDO="sudo"
fi

LOG_FILE="install_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "=========================================="
echo "Plan3 环境安装开始"
echo "时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "主机: $(hostname)"
echo "用户: $(whoami) (uid=$(id -u))"
echo "=========================================="

# ---- 1. 系统更新 ----
echo "[1/6] 系统更新..."
$SUDO apt update -y
$SUDO apt upgrade -y

# ---- 2. 安装 Docker ----
echo "[2/6] 安装 Docker + Compose 插件..."
$SUDO apt install -y docker.io docker-compose-plugin
$SUDO systemctl enable docker 2>/dev/null || true
$SUDO systemctl start docker 2>/dev/null || service docker start 2>/dev/null || true
echo "Docker 版本:"
docker version --format '{{.Server.Version}}' 2>/dev/null || echo "Docker 未启动，检查 systemctl 或 service"

# ---- 3. 安装网络工具 ----
echo "[3/6] 安装网络工具..."
$SUDO apt install -y \
    tcpreplay openvpn easy-rsa \
    tshark \
    tcpdump \
    iproute2 \
    iperf3 \
    net-tools \
    jq

echo "tcpreplay 版本:"
tcpreplay --version 2>&1 | head -1
echo "tshark 版本:"
tshark --version 2>&1 | head -1

# ---- 4. 安装 Python 环境 ----
echo "[4/6] 安装 Python 环境..."
$SUDO apt install -y \
    python3 \
    python3-pip \
    python3-venv

# 直接安装 Python 依赖 (root 环境无需 venv)
echo "[5/6] 安装 Python 依赖..."
pip3 install --upgrade pip 2>/dev/null || python3 -m pip install --upgrade pip
pip3 install \
    torch \
    numpy \
    scapy \
    pandas \
    tqdm \
    psutil \
    pyyaml \
    gensim

echo "Python 版本: $(python3 --version)"
echo "PyTorch 版本: $(python3 -c 'import torch; print(torch.__version__)')"

# ---- 6. 验证 ----
echo "[6/6] 验证安装..."
echo ""
echo "=== 安装验证 ==="
echo -n "docker:        "; docker version --format '{{.Server.Version}}' 2>/dev/null || echo "FAIL (需重新登录)"
echo -n "docker compose:"; docker compose version 2>/dev/null || echo "FAIL"
echo -n "tcpreplay:    "; tcpreplay --version 2>&1 | head -1 || echo "FAIL"
echo -n "tshark:       "; tshark --version 2>&1 | head -1 || echo "FAIL"
echo -n "iperf3:       "; iperf3 --version 2>&1 | head -1 || echo "FAIL"
echo -n "python3:      "; python3 --version 2>&1 || echo "FAIL"
echo -n "torch:        "; python3 -c 'import torch; print(torch.__version__)' 2>&1 || echo "FAIL"
echo -n "scapy:        "; python3 -c 'import scapy; print(scapy.__version__)' 2>&1 || echo "FAIL"

echo ""
echo "=========================================="
echo "安装完成。日志文件: $LOG_FILE"
echo "注意: 请重新登录以使 docker 和 wireshark 组生效。"
echo "=========================================="
