"""
Plan3 D4 - 流跟踪单元测试
验证: 五元组提取、双向流合并、乱序包归入、packet/byte 计数
用法: cd plan3 && python -m pytest tests/test_flow_tracker.py -v
"""
import sys
import os
import time
import unittest

# Add detector module to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'docker', 'detector'))

from flow_tracker import (
    FlowTable,
    FlowState,
    PacketPred,
    normalize_flow_key,
    extract_5tuple,
    _extract_5tuple_raw,
    HAS_SCAPY,
)


# ============================================================
# Helpers
# ============================================================

def make_test_packet(src_ip="10.0.0.1", dst_ip="10.0.0.2",
                     src_port=12345, dst_port=443, proto=6):
    """Generate a realistic-looking raw packet using scapy or manual construction"""
    if HAS_SCAPY:
        from scapy.all import IP, TCP, Raw
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port) / Raw(b"\x17\x03\x03\x00\x20" + b"A" * 32)
        return bytes(pkt), (src_ip, dst_ip, src_port, dst_port, proto)
    else:
        # Manual construction: minimal IPv4 + TCP header
        ip_hdr = (
            b'\x45\x00\x00\x3c'  # Version/IHL/TOS/Length
            b'\x00\x01\x00\x00'  # ID/Flags/Offset
            b'\x40' + bytes([proto]) + b'\x00\x00'  # TTL/Proto/Checksum
            + bytes(int(x) for x in src_ip.split('.'))
            + bytes(int(x) for x in dst_ip.split('.'))
        )
        tcp_hdr = (
            src_port.to_bytes(2, 'big') + dst_port.to_bytes(2, 'big')
            + b'\x00\x00\x00\x01'  # seq
            + b'\x00\x00\x00\x01'  # ack
            + b'\x50\x02\xff\xff'  # offset/flags/window
            + b'\x00\x00\x00\x00'  # checksum/urgent
        )
        raw = ip_hdr + tcp_hdr + b"\x17\x03\x03\x00\x20"
        return raw, (src_ip, dst_ip, src_port, dst_port, proto)


def make_pred(flow_id="", timestamp=0.0, packet_len=100,
              probs=None, pred_class=0):
    """Factory for PacketPred"""
    if probs is None:
        probs = [0.1, 0.8, 0.05, 0.05]
    return PacketPred(
        timestamp=timestamp, flow_id=flow_id,
        packet_index=0, packet_len=packet_len,
        probs=probs, predicted_class=pred_class,
        preprocess_ms=1.0, inference_ms=2.0,
    )


# ============================================================
# Tests: D4.1 - 五元组提取
# ============================================================

class Test5TupleExtraction(unittest.TestCase):
    """D4.1: 验证五元组 (src_ip, dst_ip, src_port, dst_port, proto) 提取"""

    def test_extract_scapy_tcp(self):
        """从 TCP 包提取五元组"""
        if not HAS_SCAPY:
            self.skipTest("scapy not available")
        raw, expected = make_test_packet("192.168.1.1", "192.168.1.2", 54321, 80, 6)
        result = extract_5tuple(raw)
        self.assertEqual(result, expected,
                         f"TCP 五元组不匹配: {result} != {expected}")

    def test_extract_scapy_udp(self):
        """从 UDP 包提取五元组"""
        if not HAS_SCAPY:
            self.skipTest("scapy not available")
        from scapy.all import IP, UDP, Raw
        raw = bytes(IP(src="10.0.0.1", dst="10.0.0.2") /
                    UDP(sport=53, dport=5353) /
                    Raw(b"\x00" * 32))
        expected = ("10.0.0.1", "10.0.0.2", 53, 5353, 17)
        result = extract_5tuple(raw)
        self.assertEqual(result, expected)

    def test_extract_raw_fallback_ipv4(self):
        """手动解析 IPv4 TCP 包"""
        raw, expected = make_test_packet("10.0.0.5", "10.0.0.6", 9999, 8080, 6)
        result = _extract_5tuple_raw(raw)
        self.assertEqual(result, expected)

    def test_extract_invalid_packet(self):
        """无效包返回 None"""
        result = extract_5tuple(b"\x00\x00\x00\x00")
        self.assertIsNone(result)


# ============================================================
# Tests: D4.2 - 双向流合并 (核心验收项)
# ============================================================

class TestBidirectionalFlowMerging(unittest.TestCase):
    """D4.2: 乱序双向包归入同一流 — 验收标准"""

    def test_same_key_both_directions(self):
        """c→s 和 s→c 包应得到相同 flow_id"""
        key1 = normalize_flow_key("10.0.0.1", "10.0.0.2", 12345, 443, 6, bidirectional=True)
        key2 = normalize_flow_key("10.0.0.2", "10.0.0.1", 443, 12345, 6, bidirectional=True)
        self.assertEqual(key1, key2,
                         f"双向流 ID 应相同: {key1} != {key2}")

    def test_same_direction_same_key(self):
        """同方向同五元组应得到相同 key"""
        key1 = normalize_flow_key("10.0.0.1", "10.0.0.2", 12345, 443, 6)
        key2 = normalize_flow_key("10.0.0.1", "10.0.0.2", 12345, 443, 6)
        self.assertEqual(key1, key2)

    def test_different_flows_different_key(self):
        """不同五元组应得到不同 key"""
        key1 = normalize_flow_key("10.0.0.1", "10.0.0.2", 12345, 443, 6)
        key2 = normalize_flow_key("10.0.0.1", "10.0.0.3", 12345, 443, 6)
        self.assertNotEqual(key1, key2)

    def test_flow_table_merges_bidirectional(self):
        """FlowTable 应自动将双向包归入同一流"""
        ft = FlowTable(bidirectional=True, timeout_seconds=300)
        t0 = time.time()

        # 客户端→服务器
        tup1 = ("10.0.0.1", "10.0.0.2", 55555, 443, 6)
        flow1 = ft.get_or_create(tup1, t0)
        flow_id_1 = flow1.flow_id

        # 服务器→客户端 (应归入同一流)
        tup2 = ("10.0.0.2", "10.0.0.1", 443, 55555, 6)
        flow2 = ft.get_or_create(tup2, t0 + 0.1)

        self.assertEqual(flow1.flow_id, flow2.flow_id,
                         f"双向包应归入同一流: {flow1.flow_id} != {flow2.flow_id}")
        self.assertEqual(ft.active_count, 1,
                         f"流表应只有 1 条流，实际: {ft.active_count}")

    def test_unidirectional_mode_separates_directions(self):
        """单向模式下，两个方向应各自独立"""
        ft = FlowTable(bidirectional=False)
        t0 = time.time()

        ft.get_or_create(("10.0.0.1", "10.0.0.2", 55555, 443, 6), t0)
        ft.get_or_create(("10.0.0.2", "10.0.0.1", 443, 55555, 6), t0 + 0.1)

        self.assertEqual(ft.active_count, 2,
                         "单向模式应有 2 条流")


# ============================================================
# Tests: D4.3 - 乱序包到达 (核心验收项)
# ============================================================

class TestOutOfOrderPackets(unittest.TestCase):
    """D4.3: 包乱序到达时 packet_index 基于到达顺序递增"""

    def setUp(self):
        self.ft = FlowTable(bidirectional=True, timeout_seconds=60)
        self.t0 = time.time()
        # 创建一条流
        tup = ("10.0.0.1", "10.0.0.2", 12345, 443, 6)
        self.flow = self.ft.get_or_create(tup, self.t0)
        self.flow_id = self.flow.flow_id

    def test_packets_added_in_arrival_order(self):
        """无论实际顺序如何，packet_index 按到达顺序递增"""
        for i in range(5):
            pred = make_pred(flow_id=self.flow_id,
                            timestamp=self.t0 + i * 0.1,
                            packet_len=100 + i * 10)
            self.ft.add_packet(self.flow_id, pred)

        flow = self.ft.get_all_flows()[0]
        indices = [p.packet_index for p in flow.packets]
        self.assertEqual(indices, [0, 1, 2, 3, 4],
                         f"packet_index 应按到达顺序: {indices}")

    def test_reverse_packets_in_same_flow(self):
        """双向包即使交替到达，都归入同一流"""
        # 使用独立的 FlowTable，不受 setUp 中已创建流的影响
        ft = FlowTable(bidirectional=True, timeout_seconds=60)
        t0 = time.time()
        tup_c2s = ("10.0.0.1", "10.0.0.2", 55555, 443, 6)
        tup_s2c = ("10.0.0.2", "10.0.0.1", 443, 55555, 6)

        # 交替插入两个方向的包
        for i in range(6):
            tup = tup_c2s if i % 2 == 0 else tup_s2c
            ft.get_or_create(tup, t0 + i * 0.05)

        self.assertEqual(ft.active_count, 1,
                         f"所有包应归入同一流，实际: {ft.active_count}")

    def test_byte_counting_accumulates(self):
        """total_bytes 应正确累加所有方向的包"""
        # 添加 c→s 包
        flow = self.ft.get_or_create(
            ("10.0.0.1", "10.0.0.2", 55555, 443, 6), self.t0)
        for size in [100, 200, 150]:
            pred = make_pred(flow_id=flow.flow_id, packet_len=size)
            self.ft.add_packet(flow.flow_id, pred)

        # 添加 s→c 包 (双向归入同一流)
        flow = self.ft.get_or_create(
            ("10.0.0.2", "10.0.0.1", 443, 55555, 6), self.t0 + 0.1)
        for size in [80, 120]:
            pred = make_pred(flow_id=flow.flow_id, packet_len=size)
            self.ft.add_packet(flow.flow_id, pred)

        self.assertEqual(flow.total_bytes, 100 + 200 + 150 + 80 + 120,
                         f"total_bytes 应 = 650, 实际: {flow.total_bytes}")
        self.assertEqual(len(flow.packets), 5,
                         f"packet 数应 = 5, 实际: {len(flow.packets)}")


# ============================================================
# Tests: D4.4 - 流表管理
# ============================================================

class TestFlowTableManagement(unittest.TestCase):
    """D4.4: 超时清理、最大流数、统计"""

    def test_flow_timeout_cleanup(self):
        """超时流应被清理"""
        ft = FlowTable(timeout_seconds=1)  # 1s 超时
        t0 = time.time()

        ft.get_or_create(("10.0.0.1", "10.0.0.2", 12345, 443, 6), t0)
        self.assertEqual(ft.active_count, 1)

        # 等待超时
        time.sleep(1.1)
        cleaned = ft.cleanup_stale(t0 + 2)

        self.assertEqual(len(cleaned), 1, "应清理 1 条超时流")
        self.assertEqual(ft.active_count, 0, "清理后活跃流应为 0")
        self.assertEqual(ft.finished_count, 1, "已完成流应为 1")

    def test_force_cleanup(self):
        """force=True 清理所有流（不论是否超时）"""
        ft = FlowTable(timeout_seconds=300)
        t0 = time.time()

        ft.get_or_create(("10.0.0.1", "10.0.0.2", 12345, 443, 6), t0)
        ft.get_or_create(("10.0.0.3", "10.0.0.4", 80, 8080, 6), t0)
        self.assertEqual(ft.active_count, 2)

        # Force cleanup (t0 + 1, 远未到 300s 超时)
        cleaned = ft.cleanup_stale(t0 + 1, force=True)
        self.assertEqual(len(cleaned), 2)
        self.assertEqual(ft.active_count, 0)

    def test_max_flows_enforcement(self):
        """超过最大流数时应清理旧流"""
        ft = FlowTable(max_flows=3, timeout_seconds=300)
        t0 = time.time()

        for i in range(5):
            ft.get_or_create(
                ("10.0.0.1", f"10.0.0.{i+2}", 12345, 443, 6), t0 + i)

        # max_flows=3，第4、5条插入时会触发 force cleanup
        # 最终不应超过 max_flows (cleanup 后至少留出 1 个位置)
        self.assertLessEqual(ft.active_count, 3,
                             f"活跃流不应超过 3, 实际: {ft.active_count}")

    def test_stats_accurate(self):
        """统计信息准确"""
        ft = FlowTable(bidirectional=True)
        t0 = time.time()

        # 创建 2 条流
        ft.get_or_create(("10.0.0.1", "10.0.0.2", 12345, 443, 6), t0)
        flow = ft.get_or_create(("10.0.0.1", "10.0.0.3", 80, 8080, 6), t0)

        # 加包
        for i in range(3):
            pred = make_pred(flow_id=flow.flow_id, packet_len=100)
            ft.add_packet(flow.flow_id, pred)

        # 标记一条流告警
        ft.mark_alarmed(flow.flow_id, 2, t0 + 1, 0.95)

        stats = ft.stats()
        self.assertEqual(stats["active_flows"], 2)
        self.assertEqual(stats["total_packets_tracked"], 3)
        self.assertEqual(stats["alarmed_flows"], 1)

    def test_finished_flows_preserved(self):
        """已清理的流保存在 finished_flows 中"""
        ft = FlowTable(timeout_seconds=0)  # 立即超时
        t0 = time.time()
        ft.get_or_create(("10.0.0.1", "10.0.0.2", 12345, 443, 6), t0)

        cleaned = ft.cleanup_stale(t0 + 1)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(ft.finished_count, 1)

        finished = ft.get_finished_flows()
        self.assertEqual(len(finished), 1)

        # clear=True 清空已完成列表
        finished2 = ft.get_finished_flows(clear=True)
        self.assertEqual(len(finished2), 1)
        self.assertEqual(ft.finished_count, 0, "clear 后应为 0")


# ============================================================
# Tests: D4.5 - FlowState / PacketPred
# ============================================================

class TestDataStructures(unittest.TestCase):
    """D4.5: 数据结构基本行为"""

    def test_flow_state_defaults(self):
        """FlowState 默认值正确"""
        flow = FlowState(
            flow_id="10.0.0.1:10.0.0.2:12345:443:6",
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=443, proto=6,
            first_seen=1000.0, last_seen=1000.0,
        )
        self.assertEqual(len(flow.packets), 0)
        self.assertEqual(flow.total_bytes, 0)
        self.assertFalse(flow.alarmed)
        self.assertEqual(flow.alarm_packet, -1)
        self.assertEqual(flow.true_label, -1)

    def test_packet_pred_fields(self):
        """PacketPred 字段完整"""
        pred = make_pred(flow_id="test:flow:1:2:6", timestamp=1234.5,
                         packet_len=256,
                         probs=[0.1, 0.7, 0.1, 0.1],
                         pred_class=1)
        self.assertEqual(pred.flow_id, "test:flow:1:2:6")
        self.assertEqual(pred.packet_len, 256)
        self.assertAlmostEqual(pred.probs[1], 0.7)
        self.assertEqual(pred.predicted_class, 1)
        self.assertGreater(pred.preprocess_ms, 0)
        self.assertGreater(pred.inference_ms, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
