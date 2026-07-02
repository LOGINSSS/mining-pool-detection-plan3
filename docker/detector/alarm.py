"""
Plan3 Detector - 告警策略模块
实现策略 A (单包)、B (多数投票)、C (平均置信度)
"""
import numpy as np
from typing import List
from flow_tracker import FlowState


def strategy_A_single_packet(flow: FlowState,
                              theta: float,
                              N: int,
                              mining_class: int) -> bool:
    """
    策略 A: 单包告警
    最近 N 个包中任一 p(mining) ≥ theta 即告警
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    for pred in recent:
        if pred.probs[mining_class] >= theta:
            return True
    return False


def strategy_B_majority_vote(flow: FlowState,
                              N: int,
                              mining_class: int) -> bool:
    """
    策略 B: 多数投票
    最近 N 个包中 mining 类超过 50% 即告警
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    if len(recent) < N:
        return False  # 包数不足 N，不触发
    mining_count = sum(1 for p in recent if p.probs[mining_class] >= 0.5)
    return mining_count > len(recent) // 2


def strategy_C_average_confidence(flow: FlowState,
                                   N: int,
                                   theta: float,
                                   mining_class: int) -> bool:
    """
    策略 C: 平均置信度
    最近 N 个包 p(mining) 平均值 ≥ theta 即告警
    """
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    if len(recent) < N:
        return False
    avg_conf = np.mean([p.probs[mining_class] for p in recent])
    return avg_conf >= theta


def check_alarm(flow: FlowState,
                strategy: str,
                N: int,
                theta: float,
                mining_class: int) -> bool:
    """
    统一的告警检查入口

    Args:
        flow: 流状态
        strategy: 'A' | 'B' | 'C'
        N: 前 N 包窗口
        theta: 置信度阈值 (A/C 使用)
        mining_class: 挖矿类别 ID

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
