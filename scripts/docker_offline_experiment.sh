#!/bin/bash
# Docker 离线模式: 挂载 PCAP 直接读取, 验证完整 Docker 环境
# 对所有挖矿+良性 PCAP 做逐包推理, 然后策略后处理
set -euo pipefail
shopt -s globstar

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

rm -rf logs/packet_logs
mkdir -p logs/packet_logs results_tables

TOTAL=0
echo "=========================================="
echo "Docker 离线全量推理"
echo "=========================================="

for label_dir in mining benign; do
  for f in pcaps/$label_dir/**/*; do
    [[ -f "$f" ]] || continue
    # 只处理 pcap/pcapng 文件
    case "$f" in
      *.pcap|*.pcapng) ;;
      *) continue ;;
    esac

    name=$(basename "$f")
    safe_name="${label_dir}__${name}"
    TOTAL=$((TOTAL + 1))

    # 容器内路径: pcaps/mining/xxx.pcap → /app/pcaps/mining/xxx.pcap
    container_path="/app/$f"

    echo "[$TOTAL] $label_dir: $name"

    # 清理旧日志
    docker compose exec -T detector bash -c "rm -f /app/logs/packet_log.jsonl /app/logs/flow_log.jsonl" 2>/dev/null || true

    # 离线推理
    docker compose exec -T detector python3 /app/main.py \
      --mode offline \
      --pcap "$container_path" \
      --config /app/configs/detector_config.yaml \
      > /dev/null 2>&1 || {
        echo "  ⚠️ detector failed for $name"
        continue
      }

    # 保存日志
    docker compose exec -T detector cat /app/logs/packet_log.jsonl 2>/dev/null > "logs/packet_logs/${safe_name}.jsonl" || true
    pkt_count=$(wc -l < "logs/packet_logs/${safe_name}.jsonl" 2>/dev/null || echo 0)
    echo "  -> $pkt_count packets"
  done
done

echo ""
echo "推理完成: $TOTAL 个 PCAP"
echo ""

# 策略分析
echo "=========================================="
echo "策略后处理分析"
echo "=========================================="

python3 scripts/analyze_replay_results.py \
  --packet_log_dir logs/packet_logs \
  --output_dir results_tables

echo ""
echo "产物:"
echo "  results_tables/T3_prefix_strategy.csv"
echo "  results_tables/T4_detection_delay.csv"
echo "  logs/packet_logs/"
