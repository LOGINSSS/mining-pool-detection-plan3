#!/usr/bin/env python3
"""
Plan3 Detector - 主程序
在线检测入口：抓包 → 预处理 → 推理 → 流跟踪 → 告警 → 日志记录

用法:
  # 在线模式 (从网卡抓包)
  python main.py --mode live --interface eth0

  # 离线模式 (从 PCAP 文件读取, 用于实验0一致性验证)
  python main.py --mode offline --pcap /app/pcaps/mining/test.pcap

  # 配置文件
  python main.py --config /app/configs/detector_config.yaml
"""
import sys
import os
import time
import signal
import argparse
from pathlib import Path
import yaml
import torch
import numpy as np

from preprocess import packet_to_bigram, tokenize_bigram
from flow_tracker import (FlowTable, extract_5tuple,
                           extract_payload_len, PacketPred)
from alarm import check_alarm
from model import DetectorModel, StudentRNN
RNN = StudentRNN  # 兼容训练脚本 pickle 类名
from logger import DetectorLogger, compute_flow_metrics
from stats import SystemStats

# UER imports (需要将 ET-BERT/uer 加入 Python 路径)
# 如果不可用，使用简化版 tokenizer
try:
    from uer.utils.constants import CLS_TOKEN
    from uer.utils.tokenizers import BertTokenizer
    from uer.utils.vocab import Vocab
    HAS_UER = True
except ImportError:
    HAS_UER = False
    CLS_TOKEN = "[CLS]"


class SimpleTokenizer:
    """简化版 tokenizer (当 UER 不可用时)"""
    def __init__(self, vocab_path: str):
        self.vocab = {}
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i

    def tokenize(self, text: str) -> list:
        return text.strip().split(' ')

    def convert_tokens_to_ids(self, tokens: list) -> list:
        return [self.vocab.get(t, 0) for t in tokens]


class Detector:
    """LPD-Miner 在线检测器"""

    def __init__(self, config_path: str):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)

        cfg = self.config

        # ---- Tokenizer ----
        if HAS_UER:
            vocab = Vocab()
            vocab.load(cfg['model']['vocab_path'])
            self.tokenizer = BertTokenizer(vocab)
        else:
            self.tokenizer = SimpleTokenizer(cfg['model']['vocab_path'])

        # ---- Model ----
        self.model = DetectorModel(
            model_path=cfg['model']['model_path'],
            word2vec_path=cfg['model']['word2vec_path'],
            word2vec_dim=cfg['model']['word2vec_dim'],
            magic_x=cfg['model']['magic_x'],
            labels_num=cfg['model']['labels_num'],
            seq_length=cfg['model']['seq_length'],
            device="cpu",
        )

        # ---- Flow Table ----
        self.flow_table = FlowTable(
            timeout_seconds=cfg['flow']['timeout_seconds'],
            max_flows=cfg['flow']['max_flows'],
            bidirectional=cfg['flow']['bidirectional'],
        )

        # ---- Alarm ----
        self.alarm_strategy = cfg['alarm']['strategy']
        self.alarm_N = cfg['alarm']['N']
        self.alarm_theta = cfg['alarm']['theta']

        # ---- Logger ----
        self.logger = DetectorLogger(
            packet_log_path=cfg['logging']['packet_log'],
            flow_log_path=cfg['logging']['flow_log'],
            system_log_path=cfg['logging']['system_log'],
        )

        # ---- Stats ----
        self.stats = SystemStats()

        # ---- Preprocess config ----
        self.payload_max_bytes = cfg['preprocess']['payload_max_bytes']
        self.seq_length = cfg['model']['seq_length']
        self.log_interval = cfg['logging'].get('log_interval_packets', 1000)

        # ---- State ----
        self.running = False
        self.last_cleanup = time.time()
        self._seen_packets: dict = {}  # flow_id → last_timestamp, 用于去重

    def process_packet(self, raw_packet, timestamp: float) -> dict:
        """
        处理单个包: 完整流水线

        Returns:
            dict with flow_id, probs, predicted_class, etc.
        """
        self.stats.record_received()

        # 1. 五元组提取
        five_tuple = extract_5tuple(raw_packet)
        if five_tuple is None:
            self.stats.record_dropped()
            return None

        # 1.5 去重：同一流+同一毫秒内的重复包（Docker bridge 3x 捕获）
        flow_key = f"{five_tuple[0]}:{five_tuple[1]}:{five_tuple[2]}:{five_tuple[3]}:{five_tuple[4]}"
        ts_ms = int(timestamp * 1000)
        seen_key = f"{flow_key}:{ts_ms}"
        if seen_key in self._seen_packets:
            return None
        self._seen_packets[seen_key] = timestamp
        # 滑动清理
        if len(self._seen_packets) > 100000:
            old_keys = sorted(self._seen_packets.keys())
            for k in old_keys[:50000]:
                del self._seen_packets[k]

        # 2. 流表查找/创建
        flow = self.flow_table.get_or_create(five_tuple, timestamp)

        # 3. 预处理: payload → bigram → token_ids
        payload_len = extract_payload_len(raw_packet)
        bigram_text = packet_to_bigram(raw_packet,
                                        self.payload_max_bytes,
                                        skip_eth_ip_tcp=True)
        src_ids, seg_ids = tokenize_bigram(
            bigram_text, self.tokenizer, CLS_TOKEN, self.seq_length
        )

        # 4. 模型推理
        probs, pred_class, pre_ms, inf_ms = self.model.predict(src_ids)

        # 5. 记录包预测
        pred = PacketPred(
            timestamp=timestamp,
            flow_id=flow.flow_id,
            packet_index=0,  # 由 flow_tracker.add_packet 设置
            packet_len=payload_len,
            probs=probs.tolist(),
            predicted_class=pred_class,
            preprocess_ms=pre_ms,
            inference_ms=inf_ms,
        )
        self.flow_table.add_packet(flow.flow_id, pred)

        # 6. 告警检查
        if not flow.alarmed:
            from alarm import get_mining_prob
            triggered = check_alarm(
                flow,
                self.alarm_strategy,
                self.alarm_N,
                self.alarm_theta,
            )
            if triggered:
                conf = get_mining_prob(probs.tolist())
                self.flow_table.mark_alarmed(
                    flow.flow_id,
                    len(flow.packets) - 1,
                    timestamp,
                    conf,
                )

        # 7. 日志记录
        self.logger.log_packet(pred)
        self.stats.record_packet(pre_ms, inf_ms)

        return {
            "flow_id": flow.flow_id,
            "probs": probs,
            "predicted_class": pred_class,
            "alarmed": flow.alarmed,
        }

    def run_live(self, interface: str):
        """在线模式: 从网卡抓包"""
        from scapy.all import sniff

        self.running = True
        print(f"[Detector] Starting live capture on {interface}...")
        print(f"[Detector] Strategy={self.alarm_strategy} "
              f"N={self.alarm_N} theta={self.alarm_theta}")

        def packet_callback(pkt):
            if not self.running:
                return False
            try:
                timestamp = time.time()
                raw = bytes(pkt)
                self.process_packet(raw, timestamp)

                # 定期状态输出
                if self.stats.packets_processed % self.log_interval == 0:
                    snap = self.stats.snapshot()
                    self.logger.log_system(snap)
                    print(f"[Stats] received={snap['packets_received']} "
                          f"processed={snap['packets_processed']} "
                          f"dropped={snap['packets_dropped']} "
                          f"pps={snap['processed_pps']}")

                # 定期流表清理
                if time.time() - self.last_cleanup > 60:
                    cleaned = self.flow_table.cleanup_stale(time.time())
                    self.logger.log_flows_batch(cleaned)
                    self.last_cleanup = time.time()

            except Exception as e:
                print(f"[Error] {e}", file=sys.stderr)
                self.stats.record_dropped()

        bpf_filter = self.config['capture'].get('filter', 'tcp or udp')
        print("[Detector] READY", flush=True)
        # 创建就绪标记文件（供网格脚本检测）
        Path("/app/logs/.detector_ready").touch()
        sniff(iface=interface,
              filter=bpf_filter,
              prn=packet_callback,
              store=False)

    def run_offline(self, pcap_path: str):
        """离线模式: 从 PCAP 文件读取 (用于实验0一致性验证)"""
        from scapy.all import rdpcap

        self.running = True
        print(f"[Detector] Reading PCAP: {pcap_path}")

        packets = rdpcap(pcap_path)
        print(f"[Detector] Total packets in PCAP: {len(packets)}")

        start_time = time.time()
        for i, pkt in enumerate(packets):
            if not self.running:
                break
            try:
                # 使用 PCAP 内的时间戳
                timestamp = float(pkt.time)
                raw = bytes(pkt)
                self.process_packet(raw, timestamp)

                if (i + 1) % self.log_interval == 0:
                    print(f"[Progress] {i+1}/{len(packets)} packets processed")

            except Exception as e:
                print(f"[Error] packet {i}: {e}", file=sys.stderr)
                self.stats.record_dropped()

        # 清理所有流
        cleaned = self.flow_table.cleanup_stale(time.time(), force=True)
        self.logger.log_flows_batch(cleaned)

        # 最终统计
        elapsed = time.time() - start_time
        final_stats = self.stats.flow_stats(self.flow_table)
        final_stats["offline_elapsed_seconds"] = round(elapsed, 2)
        self.logger.log_system(final_stats)

        print(f"\n[Detector] Offline processing complete.")
        print(f"  Packets: {final_stats['packets_processed']}")
        print(f"  Flows:   {final_stats['active_flows']} active, "
              f"{final_stats['finished_flows']} finished")
        print(f"  Alarmed: {final_stats['alarmed_flows']}")
        print(f"  Time:    {elapsed:.2f}s")

    def shutdown(self):
        """优雅关闭"""
        print("\n[Detector] Shutting down...")
        self.running = False

        # 清理所有流
        cleaned = self.flow_table.cleanup_stale(time.time(), force=True)
        self.logger.log_flows_batch(cleaned)

        # 输出最终统计
        final_stats = self.stats.flow_stats(self.flow_table)
        self.logger.log_system(final_stats)
        print(f"[Detector] Final stats: {final_stats}")


def main():
    parser = argparse.ArgumentParser(description="Plan3 LPD-Miner Detector")
    parser.add_argument("--config", type=str,
                        default="/app/configs/detector_config.yaml",
                        help="Path to YAML config file")
    parser.add_argument("--mode", type=str,
                        choices=["live", "offline"],
                        default="offline",
                        help="Detection mode")
    parser.add_argument("--interface", type=str, default="eth0",
                        help="Network interface for live mode")
    parser.add_argument("--pcap", type=str, default=None,
                        help="PCAP file for offline mode")
    args = parser.parse_args()

    detector = Detector(args.config)

    # 信号处理
    def signal_handler(sig, frame):
        detector.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    if args.mode == "live":
        detector.run_live(args.interface)
    elif args.mode == "offline":
        if not args.pcap:
            print("Error: --pcap required for offline mode", file=sys.stderr)
            sys.exit(1)
        detector.run_offline(args.pcap)


if __name__ == "__main__":
    main()
