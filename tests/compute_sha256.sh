#!/bin/bash
# ============================================================
# Plan3 - PCAP SHA-256 计算
# 对原始 PCAP 计算 hash（改 IP 回放前），记录到 T1 environment.csv
# 用法: bash scripts/compute_sha256.sh
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLAN3_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PLAN3_DIR"

OUTPUT_FILE="${1:-results_tables/pcap_sha256.csv}"

echo "Computing SHA-256 for all PCAPs..."
echo "pcap_file,sha256,size_bytes" > "$OUTPUT_FILE"

for pcap in pcaps/mining/*.pcap pcaps/mining/**/*.pcap; do
    [ -f "$pcap" ] || continue
    hash=$(sha256sum "$pcap" | awk '{print $1}')
    size=$(stat -c%s "$pcap" 2>/dev/null || stat -f%z "$pcap" 2>/dev/null)
    echo "$(basename "$pcap"),$hash,$size" | tee -a "$OUTPUT_FILE"
done

echo ""
echo "Done: $(wc -l < "$OUTPUT_FILE") entries written to $OUTPUT_FILE"
