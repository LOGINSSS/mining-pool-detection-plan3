"""
Plan3 Detector - 告警策略模块
实现策略 A (单包)、B (多数投票)、C (平均置信度)
适配 4-class LPD-Miner: class0=Benign, class1/2/3=mining
"""
import numpy as np
from typing import List
from flow_tracker import FlowState

MINING_CLASSES = [1, 2, 3]  # Stratum-BTC, ETC, XMR

def get_mining_prob(probs: List[float]) -> float:
    """计算挖矿总概率 (class1+2+3)"""
    return sum(probs[c] for c in MINING_CLASSES)

def strategy_A_single_packet(flow: FlowState, theta: float, N: int, mining_class: int) -> bool:
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    for pred in recent:
        if get_mining_prob(pred.probs) >= theta:
            return True
    return False

def strategy_B_majority_vote(flow: FlowState, N: int, mining_class: int) -> bool:
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    if len(recent) < N:
        return False
    mining_count = sum(1 for p in recent if get_mining_prob(p.probs) >= 0.5)
    return mining_count > len(recent) // 2

def strategy_C_average_confidence(flow: FlowState, N: int, theta: float, mining_class: int) -> bool:
    recent = flow.packets[-N:] if len(flow.packets) >= N else flow.packets
    if len(recent) < N:
        return False
    avg_conf = np.mean([get_mining_prob(p.probs) for p in recent])
    return avg_conf >= theta

def check_alarm(flow, strategy, N, theta, mining_class):
    if strategy == 'A':
        return strategy_A_single_packet(flow, theta, N, mining_class)
    elif strategy == 'B':
        return strategy_B_majority_vote(flow, N, mining_class)
    elif strategy == 'C':
        return strategy_C_average_confidence(flow, N, theta, mining_class)
    else:
        raise ValueError(f'Unknown strategy: {strategy}')

def compute_alarm_metrics(flow: FlowState, mining_class: int) -> dict:
    if not flow.alarmed:
        return {'alarm_triggered': False, 'ttd_ms': -1, 'btd_bytes': -1, 'alarm_packet': -1}
    ttd_ms = (flow.alarm_time - flow.first_seen) * 1000
    btd_bytes = sum(p.packet_len for p in flow.packets[:flow.alarm_packet + 1])
    return {
        'alarm_triggered': True,
        'ttd_ms': ttd_ms,
        'btd_bytes': btd_bytes,
        'alarm_packet': flow.alarm_packet,
        'alarm_confidence': flow.alarm_confidence,
    }
