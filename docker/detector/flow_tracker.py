"""
Plan3 Detector - 流跟踪模块
五元组流表管理：tracking, alarm state, cleanup
"""
import time
import hashlib
from typing import Dict, Optional, List
from dataclasses import dataclass, field
try:
    from scapy.all import IP, TCP, UDP, IPv6
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


# ============================================================
# Data Structures
# ============================================================

@dataclass
class PacketPred:
    """单包预测记录"""
    timestamp: float
    flow_id: str
    packet_index: int         # 流内序号 (从 0 开始)
    packet_len: int
    probs: List[float]        # 各类别概率
    predicted_class: int
    preprocess_ms: float
    inference_ms: float


@dataclass
class FlowState:
    """流状态"""
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int                 # 6=TCP, 17=UDP
    first_seen: float
    last_seen: float
    packets: List[PacketPred] = field(default_factory=list)
    total_bytes: int = 0
    alarmed: bool = False
    alarm_packet: int = -1     # 触发告警的包序号
    alarm_time: float = -1.0
    alarm_confidence: float = 0.0
    true_label: int = -1       # ground truth (实验时标注)


# ============================================================
# Flow Key Utils
# ============================================================

def extract_5tuple(raw_packet) -> Optional[tuple]:
    """
    从原始包提取五元组 (src_ip, dst_ip, src_port, dst_port, proto)

    修复: 当 Scapy 解析 proto≠6,17 时 (如 BTC 矿池 PCAP
    的 proto=138/145)，直接从 IP 层 payload 读取 TCP 端口。

    Args:
        raw_packet: 原始字节串 (从 IP 层或 Ethernet 层开始均可)

    Returns:
        (src_ip, dst_ip, src_port, dst_port, proto) or None
    """
    if not HAS_SCAPY:
        return _extract_5tuple_raw(raw_packet)

    try:
        pkt = IP(raw_packet)
        proto = pkt.proto
        src_ip = pkt.src
        dst_ip = pkt.dst

        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        else:
            # 非标准协议号 (如 BTC 矿池 PCAP 的 proto=138/145):
            # Scapy 不识别为 TCP/UDP，但从 IP payload 直接读端口。
            # IP payload 前 4 字节即 TCP/UDP 头 → 端口对。
            src_port, dst_port, proto = _parse_ports_from_ip_payload(
                pkt, proto
            )

        return (src_ip, dst_ip, src_port, dst_port, proto)
    except Exception:
        # Scapy 解析失败时也尝试 raw fallback
        result = _extract_5tuple_raw(raw_packet)
        if result is not None:
            return result
        return None


def _parse_ports_from_ip_payload(pkt, proto: int) -> tuple:
    """从 Scapy IP 对象的 payload 直接解析端口 (TCP/UDP 头前4字节)"""
    try:
        payload = bytes(pkt.payload)
        if len(payload) >= 4:
            src_port = int.from_bytes(payload[0:2], 'big')
            dst_port = int.from_bytes(payload[2:4], 'big')
            # 端口非零 + 原 proto 非标准 → 归一化为 TCP
            if proto not in (1, 6, 17) and (src_port > 0 or dst_port > 0):
                proto = 6
            return src_port, dst_port, proto
    except Exception:
        pass
    return 0, 0, proto


def _extract_5tuple_raw(data: bytes) -> Optional[tuple]:
    """手动解析 IPv4 五元组 (fallback)

    当 IP 头 protocol 字段为非标准值 (如 BTC 矿池 PCAP 的 138/145)
    但端口字段非零时，将 proto 归一化为 6 (TCP)。
    """
    if len(data) < 20:
        return None
    try:
        version_ihl = data[0]
        if (version_ihl >> 4) != 4:
            return None
        ihl = (version_ihl & 0x0F) * 4
        proto_raw = data[9]
        src_ip = ".".join(str(b) for b in data[12:16])
        dst_ip = ".".join(str(b) for b in data[16:20])

        if len(data) >= ihl + 4:
            src_port = int.from_bytes(data[ihl:ihl + 2], 'big')
            dst_port = int.from_bytes(data[ihl + 2:ihl + 4], 'big')
        else:
            src_port = 0
            dst_port = 0

        # 归一化: 端口非零但 proto 不是标准 TCP/UDP → 修正为 TCP
        if proto_raw not in (1, 6, 17) and (src_port > 0 or dst_port > 0):
            proto = 6  # assume TCP
        else:
            proto = proto_raw

        return (src_ip, dst_ip, src_port, dst_port, proto)
    except Exception:
        return None


def normalize_flow_key(src_ip: str, dst_ip: str,
                       src_port: int, dst_port: int,
                       proto: int,
                       bidirectional: bool = True) -> str:
    """
    生成流 ID，支持双向流合并
    双向: (ip_small, ip_large, port_small, port_large, proto)
    单向: (src_ip, dst_ip, src_port, dst_port, proto)
    """
    if bidirectional:
        if (src_ip < dst_ip or
                (src_ip == dst_ip and src_port < dst_port)):
            return f"{src_ip}:{dst_ip}:{src_port}:{dst_port}:{proto}"
        else:
            return f"{dst_ip}:{src_ip}:{dst_port}:{src_port}:{proto}"
    else:
        return f"{src_ip}:{dst_ip}:{src_port}:{dst_port}:{proto}"


def extract_payload_len(raw_packet) -> int:
    """提取 payload 长度"""
    if HAS_SCAPY:
        try:
            pkt = IP(raw_packet)
            if TCP in pkt:
                return len(pkt[TCP].payload)
            elif UDP in pkt:
                return len(pkt[UDP].payload)
        except Exception:
            pass
    return len(raw_packet) - 54  # rough estimate


# ============================================================
# Flow Table
# ============================================================

class FlowTable:
    """流表管理器"""

    def __init__(self,
                 timeout_seconds: int = 300,
                 max_flows: int = 10000,
                 bidirectional: bool = True):
        self._flows: Dict[str, FlowState] = {}
        self.timeout = timeout_seconds
        self.max_flows = max_flows
        self.bidirectional = bidirectional
        self._finished_flows: List[FlowState] = []  # 已清理的流

    def get_or_create(self, five_tuple: tuple,
                      timestamp: float) -> FlowState:
        """根据五元组获取或创建流"""
        src_ip, dst_ip, src_port, dst_port, proto = five_tuple
        flow_id = normalize_flow_key(
            src_ip, dst_ip, src_port, dst_port, proto,
            bidirectional=self.bidirectional
        )

        if flow_id not in self._flows:
            if len(self._flows) >= self.max_flows:
                self.cleanup_stale(timestamp, force=True)

            self._flows[flow_id] = FlowState(
                flow_id=flow_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                first_seen=timestamp,
                last_seen=timestamp,
            )

        return self._flows[flow_id]

    def add_packet(self, flow_id: str, pred: PacketPred) -> None:
        """记录一个包的预测结果"""
        if flow_id in self._flows:
            flow = self._flows[flow_id]
            flow.packets.append(pred)
            flow.last_seen = pred.timestamp
            flow.total_bytes += pred.packet_len
            pred.packet_index = len(flow.packets) - 1

    def mark_alarmed(self, flow_id: str,
                     packet_index: int,
                     timestamp: float,
                     confidence: float) -> None:
        """标记流已告警"""
        if flow_id in self._flows:
            flow = self._flows[flow_id]
            flow.alarmed = True
            flow.alarm_packet = packet_index
            flow.alarm_time = timestamp
            flow.alarm_confidence = confidence

    def cleanup_stale(self, current_time: float,
                      force: bool = False) -> List[FlowState]:
        """清理超时流，返回已清理的流列表"""
        stale_ids = []
        for fid, flow in self._flows.items():
            if force or (current_time - flow.last_seen > self.timeout):
                stale_ids.append(fid)

        cleaned = []
        for fid in stale_ids:
            cleaned.append(self._flows.pop(fid))
            self._finished_flows.append(cleaned[-1])

        return cleaned

    def get_all_flows(self) -> List[FlowState]:
        """获取所有当前活跃流"""
        return list(self._flows.values())

    def get_finished_flows(self, clear: bool = False) -> List[FlowState]:
        """获取已完成的流"""
        result = self._finished_flows.copy()
        if clear:
            self._finished_flows.clear()
        return result

    @property
    def active_count(self) -> int:
        return len(self._flows)

    @property
    def finished_count(self) -> int:
        return len(self._finished_flows)

    def stats(self) -> dict:
        """流表统计"""
        total_packets = sum(len(f.packets) for f in self._flows.values())
        alarmed = sum(1 for f in self._flows.values() if f.alarmed)
        return {
            "active_flows": len(self._flows),
            "finished_flows": len(self._finished_flows),
            "total_packets_tracked": total_packets,
            "alarmed_flows": alarmed,
        }
