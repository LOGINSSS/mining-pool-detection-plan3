#!/bin/bash
# ============================================================
# Plan3 D5+D6 综合验证
# D5: 模型逐包推理 (TSV)
# D6: 预处理管线一致性 (PCAP)
# 用法: bash scripts/verify_d5_d6.sh
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

MODEL_PATH="models/student_dim_16_word2vec_16_epoch_100.bin"
WORD2VEC_PATH="models/custom_word2vec_16.model"
VOCAB_PATH="models/encryptd_vocab.txt"

echo "=========================================="
echo "Plan3 D5+D6 综合验证"
echo "时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "=========================================="

# ---- 检查模型文件 ----
echo ""
echo "=== 检查模型文件 ==="
for f in "$MODEL_PATH" "$WORD2VEC_PATH" "$VOCAB_PATH"; do
    if [ -f "$f" ]; then
        echo "✅ $f ($(du -h "$f" | cut -f1))"
    else
        echo "❌ $f 不存在!" && exit 1
    fi
done

# ---- D5: 模型推理验证 ----
echo ""
echo "=========================================="
echo "D5: 模型推理验证 (TSV)"
echo "=========================================="

for tsv in datasets/xmr/test_dataset.tsv datasets/xmr/train_dataset.tsv; do
    if [ -f "$tsv" ]; then
        samples=$(($(wc -l < "$tsv") - 1))
        max_n=$((samples < 500 ? samples : 500))
        echo ""
        echo "--- $(basename "$tsv") (${max_n}/${samples} samples) ---"
        python3 scripts/consistency_check.py \
            --model_path "$MODEL_PATH" \
            --word2vec_path "$WORD2VEC_PATH" \
            --vocab_path "$VOCAB_PATH" \
            --test_tsv "$tsv" \
            --max_samples "$max_n"
    fi
done

# ---- D6: 预处理管线一致性 (挖矿 PCAP) ----
echo ""
echo "=========================================="
echo "D6: 预处理管线一致性 (PCAP)"
echo "=========================================="

# 清空旧结果
> results_tables/d6_consistency_check.csv

pcap_count=0
pass_count=0
fail_count=0

for pcap in pcaps/mining/*.pcap; do
    [ -f "$pcap" ] || continue
    pcap_count=$((pcap_count + 1))
    name=$(basename "$pcap")
    echo ""
    echo "--- [$pcap_count] $name ---"

    if python3 scripts/verify_d6_consistency.py \
        --pcap "$pcap" \
        --model_path "$MODEL_PATH" \
        --word2vec_path "$WORD2VEC_PATH" \
        --vocab_path "$VOCAB_PATH" \
        --max_packets 200 2>&1 | tail -3; then
        pass_count=$((pass_count + 1))
    else
        fail_count=$((fail_count + 1))
    fi
done

# ---- SHA-256 ----
echo ""
echo "=========================================="
echo "PCAP SHA-256 指纹"
echo "=========================================="
bash scripts/compute_sha256.sh

# ---- 汇总 ----
echo ""
echo "=========================================="
echo "D5+D6 验证完成"
echo "  D5: TSV 推理验证 ✅"
echo "  D6: $pcap_count PCAP, $pass_count pass, $fail_count fail"
echo "  SHA-256 结果: results_tables/pcap_sha256.csv"
echo "=========================================="
