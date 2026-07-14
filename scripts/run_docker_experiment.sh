#!/bin/bash
# ============================================================
# Plan3 D7-D9: Docker 全量重放实验
# 对每个 PCAP: tcpreplay → detector 实时捕获 → 日志
# 用法: bash scripts/run_docker_experiment.sh
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

RESULTS_DIR="$PLAN3_DIR/results_tables"
LOGS_DIR="$PLAN3_DIR/logs"
mkdir -p "$RESULTS_DIR" "$LOGS_DIR"

# ---- 清理旧日志 ----
echo "=== 清理旧日志 ==="
docker compose exec -T detector bash -c "rm -f /app/logs/packet_log.jsonl /app/logs/flow_log.jsonl /app/logs/system_log.jsonl" 2>/dev/null || true

PACKET_LOG_DIR="$LOGS_DIR/packet_logs"
mkdir -p "$PACKET_LOG_DIR"

# ---- 收集 PCAP 列表 ----
echo "=== 收集 PCAP 文件 ==="
MINING_DIR="$PLAN3_DIR/pcaps/mining"
BENIGN_DIR="$PLAN3_DIR/pcaps/benign"

MINING_PCAPS=($(ls "$MINING_DIR"/*.pcap 2>/dev/null))
BENIGN_PCAPS=($(find "$BENIGN_DIR" -name "*.pcap" -o -name "*.pcapng" 2>/dev/null))

echo "  挖矿 PCAP: ${#MINING_PCAPS[@]} 个"
echo "  良性 PCAP: ${#BENIGN_PCAPS[@]} 个"
echo "  合计: $((${#MINING_PCAPS[@]} + ${#BENIGN_PCAPS[@]})) 个"

# ---- 实验函数 ----
run_replay() {
    local host_path="$1"
    local label="$2"  # mining or benign
    local name
    name=$(basename "$host_path")

    # 转换为容器内路径: ~/mining-pool-detection-plan3/pcaps/xxx → /pcaps/xxx
    local container_path
    container_path=$(echo "$host_path" | sed "s|$PLAN3_DIR/pcaps|/pcaps|")

    local safe_name="${label}__${name}"
    local packet_log="$PACKET_LOG_DIR/${safe_name}.jsonl"

    echo ""
    echo "--- [$label] $name ($container_path) ---"

    # 清理容器内日志
    docker compose exec -T detector bash -c "rm -f /app/logs/packet_log.jsonl /app/logs/flow_log.jsonl" 2>/dev/null || true

    # 启动 detector
    docker compose exec -d detector bash -c "nohup python3 /app/main.py --mode live --interface eth0 --config /app/configs/detector_config.yaml > /app/logs/detector_stdout.log 2>&1 &"
    sleep 3

    # 检查 detector 是否启动成功
    if ! docker compose exec -T detector pgrep -f "main.py" > /dev/null 2>&1; then
        echo "  ⚠️ Detector 启动失败，跳过"
        return 1
    fi

    # 重放 PCAP (使用容器内路径)
    local replay_output
    replay_output=$(docker compose exec -T replay tcpreplay --intf1=eth0 --pps=500 "$container_path" 2>&1) || true
    echo "  $replay_output" | head -3

    sleep 3

    # 停止 detector
    docker compose exec -T detector pkill -f "main.py" 2>/dev/null || true
    sleep 2

    # 保存日志
    docker compose exec -T detector cat /app/logs/packet_log.jsonl 2>/dev/null > "$packet_log" || true
    local pkt_count
    pkt_count=$(wc -l < "$packet_log" 2>/dev/null || echo 0)
    echo "  捕获包数: $pkt_count"
    echo "$safe_name,$label,$pkt_count" >> "$RESULTS_DIR/T0_replay_summary.csv"
}

# ---- 运行实验 ----
echo ""
echo "=========================================="
echo "Phase 1: 重放全部 PCAP"
echo "=========================================="

# 初始化汇总文件
echo "pcap,label,packets_captured" > "$RESULTS_DIR/T0_replay_summary.csv"

TOTAL=$((${#MINING_PCAPS[@]} + ${#BENIGN_PCAPS[@]}))
COUNT=0
FAILED=0

for pcap in "${MINING_PCAPS[@]}"; do
    COUNT=$((COUNT + 1))
    echo "[$COUNT/$TOTAL]"
    if ! run_replay "$pcap" "mining"; then
        FAILED=$((FAILED + 1))
    fi
done

for pcap in "${BENIGN_PCAPS[@]}"; do
    COUNT=$((COUNT + 1))
    echo "[$COUNT/$TOTAL]"
    if ! run_replay "$pcap" "benign"; then
        FAILED=$((FAILED + 1))
    fi
done

echo ""
echo "=========================================="
echo "Phase 1 完成: $COUNT 重放, $FAILED 失败"
echo "=========================================="

# ---- Phase 2: 策略分析 ----
echo ""
echo "=========================================="
echo "Phase 2: 策略后处理分析"
echo "=========================================="

python3 scripts/analyze_replay_results.py \
    --packet_log_dir "$PACKET_LOG_DIR" \
    --output_dir "$RESULTS_DIR"

echo ""
echo "=========================================="
echo "D7-D9 Docker 实验完成"
echo "结果文件:"
echo "  $RESULTS_DIR/T0_replay_summary.csv"
echo "  $RESULTS_DIR/T3_prefix_strategy.csv"
echo "  $RESULTS_DIR/T4_detection_delay.csv"
echo "=========================================="
