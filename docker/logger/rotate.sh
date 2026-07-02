#!/bin/bash
# 日志轮转: 压缩旧日志，保留最近 N 个文件
MAX_FILES=10
LOG_DIR="/logs"

rotate() {
    local pattern="$1"
    ls -t "${LOG_DIR}/${pattern}" 2>/dev/null | tail -n +$((MAX_FILES + 1)) | xargs -r rm -f
}

while true; do
    rotate "*.jsonl"
    sleep 3600  # 每小时检查一次
done
