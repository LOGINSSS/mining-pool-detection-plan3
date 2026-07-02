"""
Plan3 Detector - 日志模块
记录逐包预测、逐流告警、系统指标
"""
import json
import os
import time
from typing import List
from flow_tracker import FlowState, PacketPred


class DetectorLogger:
    """检测器日志管理器"""

    def __init__(self,
                 packet_log_path: str,
                 flow_log_path: str,
                 system_log_path: str):
        self.packet_log_path = packet_log_path
        self.flow_log_path = flow_log_path
        self.system_log_path = system_log_path

        # 确保目录存在
        for path in [packet_log_path, flow_log_path, system_log_path]:
            os.makedirs(os.path.dirname(path), exist_ok=True)

        self.packet_count = 0
        self.last_log_time = time.time()

    def log_packet(self, pred: PacketPred) -> None:
        """记录单包预测 (JSON Lines 格式)"""
        record = {
            "timestamp": pred.timestamp,
            "flow_id": pred.flow_id,
            "packet_index": pred.packet_index,
            "packet_len": pred.packet_len,
            "probs": pred.probs,
            "predicted_class": pred.predicted_class,
            "preprocess_ms": round(pred.preprocess_ms, 4),
            "inference_ms": round(pred.inference_ms, 4),
        }
        with open(self.packet_log_path, 'a') as f:
            f.write(json.dumps(record) + '\n')
        self.packet_count += 1

    def log_flow(self, flow: FlowState, scenario: str = "") -> None:
        """记录流级告警 (流结束时调用)"""
        record = {
            "scenario": scenario,
            "flow_id": flow.flow_id,
            "true_label": flow.true_label,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "proto": flow.proto,
            "first_seen": flow.first_seen,
            "last_seen": flow.last_seen,
            "total_packets": len(flow.packets),
            "total_bytes": flow.total_bytes,
            "alarmed": flow.alarmed,
            "alarm_packet": flow.alarm_packet,
            "alarm_time": flow.alarm_time,
            "alarm_confidence": round(flow.alarm_confidence, 4),
        }
        with open(self.flow_log_path, 'a') as f:
            f.write(json.dumps(record) + '\n')

    def log_system(self, stats: dict) -> None:
        """记录系统指标"""
        record = {
            "timestamp": time.time(),
            **stats,
        }
        with open(self.system_log_path, 'a') as f:
            f.write(json.dumps(record) + '\n')

    def log_flows_batch(self, flows: List[FlowState],
                        scenario: str = "") -> None:
        """批量记录流日志"""
        for flow in flows:
            self.log_flow(flow, scenario)


def compute_flow_metrics(flows: List[FlowState],
                         mining_class: int) -> dict:
    """
    从流列表计算流级评估指标

    Args:
        flows: 已完成的流列表
        mining_class: 挖矿类别 ID

    Returns:
        dict with tp, fp, tn, fn, precision, recall, f1, etc.
    """
    tp = fp = tn = fn = 0
    ttds = []
    btds = []

    for flow in flows:
        is_mining = (flow.true_label == mining_class)
        if is_mining and flow.alarmed:
            tp += 1
            ttds.append((flow.alarm_time - flow.first_seen) * 1000)
            btds.append(sum(p.packet_len
                            for p in flow.packets[:flow.alarm_packet + 1]))
        elif is_mining and not flow.alarmed:
            fn += 1
        elif not is_mining and flow.alarmed:
            fp += 1
        elif not is_mining and not flow.alarmed:
            tn += 1

    eps = 1e-9
    precision = tp / (tp + fp + eps)
    recall = tp / (tp + fn + eps)
    f1 = 2 * precision * recall / (precision + recall + eps)

    import numpy as np
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "total_flows": len(flows),
        "false_per_1000_benign": round(fp / max(tn + fp, 1) * 1000, 2),
        "mean_ttd_ms": round(np.mean(ttds), 2) if ttds else -1,
        "p50_ttd_ms": round(np.percentile(ttds, 50), 2) if ttds else -1,
        "p95_ttd_ms": round(np.percentile(ttds, 95), 2) if ttds else -1,
        "mean_btd_bytes": round(np.mean(btds), 2) if btds else -1,
    }
