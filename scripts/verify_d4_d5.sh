#!/bin/bash
# ============================================================
# Plan3 D4+D5 联合验证脚本
# D4: 运行 flow_tracker 单元测试
# D5: 运行离线一致性检查
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

echo "=========================================="
echo "Plan3 D4+D5 联合验证"
echo "时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "=========================================="

# ---- D4: 单元测试 ----
echo ""
echo "=== D4: 流跟踪单元测试 ==="
echo ""

# 直接运行 Python 测试 (无需 pytest)
python3 tests/test_flow_tracker.py
D4_EXIT=$?

if [ $D4_EXIT -eq 0 ]; then
    echo ""
    echo "✅ D4 通过: 五元组提取、双向流合并、乱序包归入同一流"
else
    echo ""
    echo "❌ D4 失败: 请检查测试输出"
    exit 1
fi

# ---- D5: 一致性验证 ----
echo ""
echo "=== D5: 离线一致性验证 ==="
echo ""

# 查找模型文件
MODEL_PATH=""
WORD2VEC_PATH=""
VOCAB_PATH=""
TEST_TSV="../valid/test_dataset.tsv"

# 尝试在 models/ 目录查找
for f in models/student_dim_*.bin models/*.bin; do
    if [ -f "$f" ]; then
        MODEL_PATH="$f"
        break
    fi
done

for f in models/custom_word2vec_*.model ../custom_word2vec_*.model; do
    if [ -f "$f" ]; then
        WORD2VEC_PATH="$f"
        break
    fi
done

for f in models/encryptd_vocab.txt ../models/encryptd_vocab.txt; do
    if [ -f "$f" ]; then
        VOCAB_PATH="$f"
        break
    fi
done

if [ -z "$MODEL_PATH" ] || [ -z "$WORD2VEC_PATH" ] || [ -z "$VOCAB_PATH" ]; then
    echo "⚠️  模型文件未找到，跳过 D5 一致性检查。"
    echo ""
    echo "请将以下文件放入 plan3/models/ 后重新运行:"
    echo "  - student_dim_*_epoch_*.bin  (学生模型)"
    echo "  - custom_word2vec_*.model    (Word2Vec 词向量)"
    echo "  - encryptd_vocab.txt         (BERT 词表)"
    echo ""
    echo "D4 验证已完成，D5 待模型文件就绪后运行:"
    echo "  python3 scripts/consistency_check.py \\"
    echo "      --model_path models/xxx.bin \\"
    echo "      --word2vec_path models/xxx.model \\"
    echo "      --vocab_path models/xxx.txt \\"
    echo "      --test_tsv ../valid/test_dataset.tsv"
else
    echo "模型文件: $MODEL_PATH"
    echo "Word2Vec:  $WORD2VEC_PATH"
    echo "Vocab:     $VOCAB_PATH"
    echo "测试集:    $TEST_TSV"
    echo ""

    python3 scripts/consistency_check.py \
        --model_path "$MODEL_PATH" \
        --word2vec_path "$WORD2VEC_PATH" \
        --vocab_path "$VOCAB_PATH" \
        --test_tsv "$TEST_TSV" \
        --max_samples 200

    D5_EXIT=$?
    if [ $D5_EXIT -eq 0 ]; then
        echo "✅ D5 通过: 离线一致性验证完成"
    else
        echo "❌ D5 失败: 请检查错误输出"
        exit 1
    fi
fi

echo ""
echo "=========================================="
echo "D4+D5 验证完成"
echo "=========================================="
