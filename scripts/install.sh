#!/bin/bash
# ============================================================
# Plan3 D2: 云端环境安装脚本
# 目标: S1/S2 云实例 (Ubuntu 22.04/24.04)
# 用途: 一键安装所有实验依赖
# ============================================================
set -euo pipefail

LOG_FILE="install_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "=========================================="
echo "Plan3 环境安装开始"
echo "时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "主机: $(hostname)"
echo "=========================================="

# ---- 1. 系统更新 ----
echo "[1/6] 系统更新..."
sudo apt update -y
sudo apt upgrade -y

# ---- 2. 安装 Docker ----
echo "[2/6] 安装 Docker + Compose 插件..."
sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable docker
sudo systemctl start docker
sudo usermod -aG docker "$USER"
echo "Docker 版本:"
docker version --format '{{.Server.Version}}' 2>/dev/null || echo "需要重新登录使 docker 组生效"

# ---- 3. 安装网络工具 ----
echo "[3/6] 安装网络工具..."
sudo apt install -y \
    tcpreplay \
    tshark \
    tcpdump \
    iproute2 \
    iperf3 \
    net-tools \
    jq

# 配置 tshark 允许非 root 抓包
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark "$USER"

echo "tcpreplay 版本:"
tcpreplay --version 2>&1 | head -1
echo "tshark 版本:"
tshark --version 2>&1 | head -1

# ---- 4. 安装 Python 环境 ----
echo "[4/6] 安装 Python 环境..."
sudo apt install -y \
    python3 \
    python3-pip \
    python3-venv

# 创建虚拟环境
python3 -m venv venv
source venv/bin/activate

# ---- 5. 安装 Python 依赖 ----
echo "[5/6] 安装 Python 依赖..."
pip install --upgrade pip
pip install \
    torch \
    numpy \
    scapy \
    pandas \
    tqdm \
    psutil \
    pyyaml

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
