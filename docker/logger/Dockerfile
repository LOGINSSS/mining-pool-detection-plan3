# ============================================================
# Plan3 Logger 容器 (可选)
# 轻量日志收集与轮转，也可直接用 Docker volume 替代
# ============================================================
FROM ubuntu:24.04

RUN apt update && apt install -y \
    jq \
    moreutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /logs

# 简单的日志轮转脚本
COPY rotate.sh /rotate.sh
RUN chmod +x /rotate.sh

CMD ["sleep", "infinity"]
