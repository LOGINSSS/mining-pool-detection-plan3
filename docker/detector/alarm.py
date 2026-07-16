"""
Plan3 Detector - 告警策略模块
实现策略 A (单包)、B (多数投票)、C (平均置信度)
适配 4-class LPD-Miner: class0=Benign, class1/2/3=Mining
"""
import numpy as np
from typing import List
from flow_tracker import FlowState

MINING_CLASSES = [1, 2, 3]  # Stratum-BTC, Stratum-ETC, Stratum-XMR


def get_mining_prob(probs: List[float]) -> float:
    """计算挖矿总概率 (class1+2+3)"""
    return sum(probs[c] for c in MINING_CLASSES)


def strategy_A_single_packet(flow: FlowState, theta: float) -> bool:
    """
    策略 A: 单包阈值
    最后一个包的 p(mining) >= theta 即告警
    """
    if len(flow.packets) == 0:
        return False
    return get_mining_prob(flow.packets[-1].probs) >= theta


def strategy_B_majority_vote(flow: FlowState, N: int) -> bool:
    """
    策略 B: 多数投票
    取最近 effective_N 个包，mining 类别超过半数即告警
    effective_N = min(N, len(flow.packets))
    """
    effective_N = min(N, len(flow.packets))
    if effective_N == 0:
        return False
    recent = flow.packets[-effective_N:]
    mining_count = sum(1 for p in recent if get_mining_prob(p.probs) >= 0.5)
    return mining_count > effective_N // 2


def strategy_C_average_confidence(flow: FlowState,
                                   N: int,
                                   theta: float) -> bool:
    """
    策略 C: 平均置信度
    取最近 effective_N 个包的 p(mining) 平均值，>= theta 即告警
    effective_N = min(N, len(flow.packets))
    """
    effective_N = min(N, len(flow.packets))
    if effective_N == 0:
        return False
    recent = flow.packets[-effective_N:]
    avg_conf = np.mean([get_mining_prob(p.probs) for p in recent])
    return avg_conf >= theta


def check_alarm(flow: FlowState,
                strategy: str,
                N: int,
                theta: float) -> bool:
    """
    统一的告警检查入口

    Args:
        flow: 流状态
        strategy: 'A' | 'B' | 'C'
        N: 包窗口大小（实际使用 min(N, len(flow.packets))）
        theta: 置信度阈值 (策略 A/C 使用)

    Returns:
        True 如果触发告警
    """
    if strategy == 'A':
        return strategy_A_single_packet(flow, theta)
    elif strategy == 'B':
        return strategy_B_majority_vote(flow, N)
    elif strategy == 'C':
        return strategy_C_average_confidence(flow, N, theta)
    else:
        raise ValueError(f"Unknown strategy: {strategy}")


def compute_alarm_metrics(flow: FlowState) -> dict:
    """
    计算流的告警相关指标
    """
    if not flow.alarmed:
        return {
            "alarm_triggered": False,
            "ttd_ms": -1,
            "btd_bytes": -1,
            "alarm_packet": -1,
        }

    ttd_ms = (flow.alarm_time - flow.first_seen) * 1000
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
