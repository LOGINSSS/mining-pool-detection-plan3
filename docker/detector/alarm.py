"""
Plan3 Detector - 告警策略模块
实现策略 A (单包)、B (多数投票)、C (平均置信度)
"""
import numpy as np
from typing import List
from flow_tracker import FlowState


def _get_mining_conf(pred, mining_class):
    """兼容 int (单类) 和 list (多类) 的挖矿置信度"""
    if isinstance(mining_class, list):
        return max(pred.probs[mc] for mc in mining_class if mc < len(pred.probs))
    return pred.probs[mining_class]


def strategy_A_single_packet(flow: FlowState,
                              theta: float,
                              N: int,
                              mining_class) -> bool:
    """
    策略 A: 单包告警
    最近 N 个包中任一 p(mining) ≥ theta 即告警
    mining_class 可以是 int (单类) 或 list (多类取 max)
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    for pred in recent:
        if _get_mining_conf(pred, mining_class) >= theta:
            return True
    return False


def strategy_B_majority_vote(flow: FlowState,
                              N: int,
                              mining_class) -> bool:
    """
    策略 B: 多数投票
    最近 N 个包中 mining 类超过 50% 即告警
    流包数 < N 时，effective_N = 实际包数（不强制要求满 N）
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    effective_N = len(recent)
    if effective_N == 0:
        return False
    mining_count = sum(1 for p in recent if _get_mining_conf(p, mining_class) >= 0.5)
    return mining_count > effective_N // 2


def strategy_C_average_confidence(flow: FlowState,
                                   N: int,
                                   theta: float,
                                   mining_class) -> bool:
    """
    策略 C: 平均置信度
    最近 N 个包 p(mining) 平均值 ≥ theta 即告警
    流包数 < N 时，effective_N = 实际包数（不强制要求满 N）
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    if len(recent) == 0:
        return False
    avg_conf = np.mean([_get_mining_conf(p, mining_class) for p in recent])
    return avg_conf >= theta


def check_alarm(flow: FlowState,
                strategy: str,
                N: int,
                theta: float,
                mining_class) -> bool:
    """
    统一的告警检查入口

    Args:
        flow: 流状态
        strategy: 'A' | 'B' | 'C'
        N: 前 N 包窗口
        theta: 置信度阈值 (A/C 使用)
        mining_class: 挖矿类别 ID (int) 或列表 (取 max prob)

    Returns:
        True 如果触发告警
    """
    if strategy == 'A':
        return strategy_A_single_packet(flow, theta, N, mining_class)
    elif strategy == 'B':
        return strategy_B_majority_vote(flow, N, mining_class)
    elif strategy == 'C':
        return strategy_C_average_confidence(flow, N, theta, mining_class)
    else:
        raise ValueError(f"Unknown strategy: {strategy}")


def compute_alarm_metrics(flow: FlowState,
                          mining_class: int) -> dict:
    """
    计算流的告警相关指标

    Returns:
        dict with ttd_ms, btd_bytes, alarm_triggered, etc.
    """
    if not flow.alarmed:
        return {
            "alarm_triggered": False,
            "ttd_ms": -1,
            "btd_bytes": -1,
            "alarm_packet": -1,
        }

    ttd_ms = (flow.alarm_time - flow.first_seen) * 1000

    # 计算到告警为止的字节数
    btd_bytes = sum(
        p.packet_len for p in flow.packets[:flow.alarm_packet + 1]
    )

    return {
        "alarm_triggered": True,
        "ttd_ms": ttd_ms,
        "btd_bytes": btd_bytes,
        "alarm_packet": flow.alarm_packet,
        "alarm_confidence": flow.alarm_confidence,
    }
