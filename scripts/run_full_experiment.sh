#!/bin/bash
# ============================================================
# Plan3 D7-D10: 全量离线实验 (44 PCAPs)
# 对每个 PCAP: Docker detector 离线推理 → 保存逐包日志
# 用法: bash scripts/run_full_experiment.sh
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

PACKET_LOG_DIR="$PLAN3_DIR/logs/packet_logs"
RESULTS_DIR="$PLAN3_DIR/results_tables"
mkdir -p "$PACKET_LOG_DIR" "$RESULTS_DIR"

# ---- 清理旧数据 ----
echo "=== 清理旧日志 ==="
rm -rf "$PACKET_LOG_DIR"/*
rm -f "$RESULTS_DIR"/T0_replay_summary.csv

# ---- 收集所有 PCAP 文件 ----
echo "=== 扫描 PCAP 文件 ==="
mapfile -t MINING_PCAPS < <(find pcaps/mining -type f \( -name "*.pcap" -o -name "*.pcapng" \) 2>/dev/null | sort)
mapfile -t BENIGN_PCAPS < <(find pcaps/benign -type f \( -name "*.pcap" -o -name "*.pcapng" \) 2>/dev/null | sort)

echo "  挖矿 PCAP: ${#MINING_PCAPS[@]} 个"
for f in "${MINING_PCAPS[@]}"; do echo "    - $f"; done
echo "  良性 PCAP: ${#BENIGN_PCAPS[@]} 个"
for f in "${BENIGN_PCAPS[@]}"; do echo "    - $f"; done
echo "  合计: $((${#MINING_PCAPS[@]} + ${#BENIGN_PCAPS[@]})) 个"

# ---- 创建实验专用配置 (告警关闭, 纯推理记录) ----
EXPERIMENT_CONFIG="$PLAN3_DIR/configs/experiment_config.yaml"
cat > "$EXPERIMENT_CONFIG" << 'YAML'
model:
  type: "word2vec_bilstm"
  model_path: "/app/models/student_dim_16_word2vec_16_epoch_100.bin"
  vocab_path: "/app/models/encryptd_vocab.txt"
  word2vec_path: "/app/models/custom_word2vec_16.model"
  seq_length: 128
  labels_num: 4
  mining_class: 0
  word2vec_dim: 16
  magic_x: 16

capture:
  interface: "eth0"
  filter: "tcp or udp"
  snapshot_length: 256
  read_timeout_ms: 100

preprocess:
  payload_max_bytes: 64
  bigram_mode: true

alarm:
  strategy: "A"
  N: 999
  theta: 2.0

flow:
  timeout_seconds: 999999
  max_flows: 100000
  bidirectional: true

logging:
  packet_log: "/app/logs/packet_log.jsonl"
  flow_log: "/app/logs/flow_log.jsonl"
  system_log: "/app/logs/system_log.jsonl"
  log_interval_packets: 5000
YAML

# ---- 逐 PCAP 推理 ----
echo ""
echo "=========================================="
echo "Phase 1: 全量离线推理"
echo "=========================================="

TOTAL=$((${#MINING_PCAPS[@]} + ${#BENIGN_PCAPS[@]}))
COUNT=0
FAILED=0

run_inference() {
    local host_path="$1"
    local label="$2"  # mining | benign
    local name
    name=$(basename "$host_path")
    local container_path="/app/$host_path"
    local safe_name="${label}__${name}"
    local packet_log="$PACKET_LOG_DIR/${safe_name}.jsonl"

    COUNT=$((COUNT + 1))
    echo ""
    echo "[$COUNT/$TOTAL] $label: $name"

    # 清理容器内日志
    docker compose exec -T detector bash -c "rm -f /app/logs/packet_log.jsonl /app/logs/flow_log.jsonl /app/logs/system_log.jsonl" 2>/dev/null || true

    # 离线推理
    local t0
    t0=$(date +%s)
    if docker compose exec -T detector python3 /app/main.py \
        --mode offline \
        --pcap "$container_path" \
        --config /app/configs/experiment_config.yaml \
        > /dev/null 2>&1; then

        local t1
        t1=$(date +%s)
        local dt=$((t1 - t0))

        # 保存日志
        docker compose exec -T detector cat /app/logs/packet_log.jsonl 2>/dev/null > "$packet_log" || true
        local pkt_count
        pkt_count=$(wc -l < "$packet_log" 2>/dev/null || echo 0)
        echo "  ✅ ${pkt_count} packets (${dt}s)"
        echo "$host_path,$label,$pkt_count,$dt" >> "$RESULTS_DIR/T0_replay_summary.csv"
    else
        echo "  ❌ 推理失败"
        FAILED=$((FAILED + 1))
        echo "$host_path,$label,0,0" >> "$RESULTS_DIR/T0_replay_summary.csv"
    fi
}

# 初始化汇总文件
echo "pcap,label,packets_captured,elapsed_seconds" > "$RESULTS_DIR/T0_replay_summary.csv"

# 先跑挖矿 (小文件, 快速验证)
echo ""
echo "--- 挖矿 PCAP ---"
for pcap in "${MINING_PCAPS[@]}"; do
    run_inference "$pcap" "mining"
done

# 再跑良性
echo ""
echo "--- 良性 PCAP ---"
for pcap in "${BENIGN_PCAPS[@]}"; do
    run_inference "$pcap" "benign"
done

echo ""
echo "=========================================="
echo "Phase 1 完成: $COUNT 推理, $FAILED 失败"
echo "=========================================="

# ---- Phase 2: 策略后处理分析 ----
echo ""
echo "=========================================="
echo "Phase 2: 策略后处理分析"
echo "=========================================="

python3 scripts/analyze_full_results.py \
    --packet_log_dir "$PACKET_LOG_DIR" \
    --output_dir "$RESULTS_DIR" \
    --mining_class 0

echo ""
echo "=========================================="
echo "✅ D7-D10 全量实验完成"
echo "产物:"
echo "  $RESULTS_DIR/T0_replay_summary.csv"
echo "  $RESULTS_DIR/T3_prefix_strategy.csv"
echo "  $RESULTS_DIR/T4_detection_delay.csv"
echo "  $RESULTS_DIR/T9_flow_alarm_log.csv"
echo "=========================================="
