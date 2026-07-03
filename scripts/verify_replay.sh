#!/bin/bash
# ============================================================
# Plan3 D3: 回放验证脚本
# 验证 replay 容器能向 expnet 发送 PCAP，
# detector 容器能通过 tshark 接收包
# ============================================================
set -euo pipefail

echo "=========================================="
echo "Plan3 D3 - 回放验证"
echo "时间: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "=========================================="

# ---- 1. 检查容器状态 ----
echo ""
echo "[1/5] 检查容器状态..."
docker compose ps

# ---- 2. 验证 expnet 网络连通性 ----
echo ""
echo "[2/5] 验证网络连通性..."
echo -n "replay → detector ping: "
docker compose exec -T replay ping -c 2 -W 2 192.168.100.10 2>&1 | tail -1 || echo "FAIL"

echo -n "detector → replay ping: "
docker compose exec -T detector ping -c 2 -W 2 replay 2>&1 | tail -1 || echo "FAIL"

# ---- 3. 验证 detector 抓包能力 ----
echo ""
echo "[3/5] 验证 detector 抓包能力..."
# 在 detector 上启动 tshark 抓包 (后台)
docker compose exec -T detector timeout 10 tshark -i eth0 -c 20 -T fields \
    -e frame.time_epoch -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
    2>&1 > /tmp/detector_capture_test.txt &
TSHARK_PID=$!
sleep 2

# 从 replay 向 detector ping (产生流量)
docker compose exec -T replay ping -c 5 192.168.100.10 2>&1 > /dev/null

sleep 3
wait $TSHARK_PID 2>/dev/null || true

echo "抓包结果:"
cat /tmp/detector_capture_test.txt 2>/dev/null || echo "(无输出, 可能权限问题)"
echo ""

# ---- 4. 验证 tcpreplay 可用性 ----
echo ""
echo "[4/5] 验证 tcpreplay 可用性..."
docker compose exec -T replay tcpreplay --version 2>&1 | head -1

# ---- 5. 如果有测试 PCAP，试回放 ----
echo ""
echo "[5/5] 检查 PCAP 目录..."
PCAP_COUNT=$(docker compose exec -T replay sh -c "ls /pcaps/mining/*.pcap /pcaps/benign/*.pcap 2>/dev/null | wc -l" 2>/dev/null || echo "0")
echo "可用 PCAP 文件数: $PCAP_COUNT"

if [ "$PCAP_COUNT" -gt 0 ]; then
    echo ""
    echo "发现 PCAP 文件，尝试回放测试..."
    TEST_PCAP=$(docker compose exec -T replay sh -c "ls /pcaps/mining/*.pcap /pcaps/benign/*.pcap 2>/dev/null | head -1")
    echo "测试文件: $TEST_PCAP"

    # 启动 detector tshark 抓包
    timeout 15 docker compose exec -T detector tshark -i eth0 -c 100 -q 2>&1 &
    TSHARK_PID=$!
    sleep 2

    # tcpreplay 回放
    docker compose exec -T replay timeout 10 tcpreplay --intf1=eth0 --pps=100 "$TEST_PCAP" 2>&1 || true

    wait $TSHARK_PID 2>/dev/null || true
    echo "回放测试完成。"
else
    echo "未发现 PCAP 文件。将 PCAP 放入 pcaps/mining/ 和 pcaps/benign/ 后重新运行此脚本。"
fi

echo ""
echo "=========================================="
echo "D3 验证完成"
echo "下一步: 放入 PCAP 文件后执行 D4-D5"
echo "=========================================="
