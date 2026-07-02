# ============================================================
# Plan3 Replay 容器镜像
# 基于 Ubuntu 24.04 + tcpreplay + 网络工具
# ============================================================
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt update && apt install -y \
    tcpreplay \
    tshark \
    tcpdump \
    iproute2 \
    iputils-ping \
    net-tools \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /pcaps

# 默认睡眠，手动执行 tcpreplay 回放
CMD ["sleep", "infinity"]
