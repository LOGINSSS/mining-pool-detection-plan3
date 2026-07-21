# ============================================================
# Plan3 Detector 容器镜像
# 基于 Ubuntu 22.04 + Python 3.10
# ============================================================
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# ---- 系统依赖 ----
RUN apt update && apt install -y \
    python3 \
    python3-pip \
    tshark \
    tcpdump \
    iproute2 \
    net-tools \
    iputils-ping \
    procps \
    && rm -rf /var/lib/apt/lists/*

# 配置 tshark 非 root 抓包
RUN mkdir -p /app/logs /app/configs /app/models /app/results_tables /app/pcaps

# ---- Python 依赖 ----
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir -r /tmp/requirements.txt

# ---- 应用代码 ----
WORKDIR /app
COPY main.py /app/main.py
COPY preprocess.py /app/preprocess.py
COPY flow_tracker.py /app/flow_tracker.py
COPY alarm.py /app/alarm.py
COPY model.py /app/model.py
COPY logger.py /app/logger.py
COPY stats.py /app/stats.py
COPY batch_buffer.py /app/batch_buffer.py

# ---- 入口 ----
# 默认睡眠，通过 docker compose exec 手动启动检测程序
CMD ["sleep", "infinity"]
