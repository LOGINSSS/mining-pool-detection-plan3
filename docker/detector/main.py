#!/usr/bin/env python3
"""
Plan3 Detector - 主程序
抓包 → 预处理 → 批量推理 → 流跟踪 → 告警 → 日志

用法:
  python main.py --mode live --interface eth0    # 在线 (AF_PACKET + batch)
  python main.py --mode offline --pcap xxx.pcap  # 离线
"""
import sys
import os
import time
import signal
import argparse
import socket
from pathlib import Path
import yaml
import torch
import numpy as np

from preprocess import packet_to_bigram, tokenize_bigram
from flow_tracker import (FlowTable, extract_5tuple,
                           extract_payload_len, PacketPred,
                           _extract_5tuple_raw)
from alarm import check_alarm
from model import DetectorModel
from logger import DetectorLogger, compute_flow_metrics
from stats import SystemStats

try:
    from uer.utils.constants import CLS_TOKEN
    from uer.utils.tokenizers import BertTokenizer
    from uer.utils.vocab import Vocab
    HAS_UER = True
except ImportError:
    HAS_UER = False
    CLS_TOKEN = "[CLS]"

BATCH_SIZE = 256
BATCH_TIMEOUT = 0.1
TCPDUMP_BUFFER_MB = 4


class SimpleTokenizer:
    def __init__(self, vocab_path: str):
        self.vocab = {}
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i
    def tokenize(self, text: str) -> list:
        return text.strip().split(' ')
    def convert_tokens_to_ids(self, tokens: list) -> list:
        return [self.vocab.get(t, 0) for t in tokens]


class BatchBuffer:
    def __init__(self, detector: "Detector"):
        self.det = detector
        self.items = []
        self.last_flush = time.time()

    def add(self, pre: dict, pre_time: float) -> bool:
        self.items.append({"pre": pre, "pre_time": pre_time})
        return len(self.items) >= BATCH_SIZE

    def needs_flush(self) -> bool:
        return len(self.items) > 0 and (time.time() - self.last_flush) > BATCH_TIMEOUT

    def flush(self):
        if not self.items:
            return
        all_ids = [item["pre"]["src_ids"] for item in self.items]
        probs, preds, pre_ms, inf_ms = self.det.model.predict_batch(all_ids)
        for i, item in enumerate(self.items):
            self.det._postprocess(item["pre"], probs[i], int(preds[i]),
                                  pre_ms[i], inf_ms[i])
        self.items.clear()
        self.last_flush = time.time()

        boundary = self.det.stats.packets_processed // self.det.log_interval
        if not hasattr(self, '_last_boundary'):
            self._last_boundary = -1
        if boundary > self._last_boundary:
            self._last_boundary = boundary
            snap = self.det.stats.snapshot()
            self.det.logger.log_system(snap)
            print(f"[Stats] recv={snap['packets_received']} "
                  f"proc={snap['packets_processed']} "
                  f"pps={snap['processed_pps']}")


class Detector:
    def __init__(self, config_path: str):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        cfg = self.config

        if HAS_UER:
            vocab = Vocab(); vocab.load(cfg['model']['vocab_path'])
            self.tokenizer = BertTokenizer(vocab)
        else:
            self.tokenizer = SimpleTokenizer(cfg['model']['vocab_path'])

        self.model = DetectorModel(
            model_path=cfg['model']['model_path'],
            word2vec_path=cfg['model']['word2vec_path'],
            word2vec_dim=cfg['model']['word2vec_dim'],
            magic_x=cfg['model']['magic_x'],
            labels_num=cfg['model']['labels_num'],
            seq_length=cfg['model']['seq_length'],
            device="cpu",
        )
        self.flow_table = FlowTable(
            timeout_seconds=cfg['flow']['timeout_seconds'],
            max_flows=cfg['flow']['max_flows'],
            bidirectional=cfg['flow']['bidirectional'],
        )
        self.alarm_strategy = cfg['alarm']['strategy']
        self.alarm_N = cfg['alarm']['N']
        self.alarm_theta = cfg['alarm']['theta']
        mc = cfg['model'].get('mining_class') or cfg['model'].get('mining_classes', [1, 2, 3])
        self.mining_classes = mc if isinstance(mc, list) else [mc]

        self.logger = DetectorLogger(
            packet_log_path=cfg['logging']['packet_log'],
            flow_log_path=cfg['logging']['flow_log'],
            system_log_path=cfg['logging']['system_log'],
        )
        self.stats = SystemStats()
        self.payload_max_bytes = cfg['preprocess']['payload_max_bytes']
        self.seq_length = cfg['model']['seq_length']
        self.log_interval = cfg['logging'].get('log_interval_packets', 1000)
        self.batch_buffer = BatchBuffer(self)
        self._cls_token = CLS_TOKEN
        self._seen_packets: dict = {}
        self.running = False
        self.last_cleanup = time.time()

    def _preprocess(self, raw_packet, timestamp: float) -> dict:
        """手工解析五元组(无Scapy开销)→去重→流表→bigram→tokenize"""
        five_tuple = _extract_5tuple_raw(raw_packet[14:])
        if five_tuple is None:
            self.stats.record_dropped()
            return None

        # 去重——用微秒时间戳避免高 pps 下误判
        ts_us = int(timestamp * 1_000_000)
        flow_key = (f"{five_tuple[0]}:{five_tuple[1]}:"
                    f"{five_tuple[2]}:{five_tuple[3]}:{five_tuple[4]}")
        seen_key = f"{flow_key}:{ts_us}"
        if seen_key in self._seen_packets:
            return None
        if len(self._seen_packets) > 100000:
            old_keys = sorted(self._seen_packets.keys())
            for k in old_keys[:50000]:
                del self._seen_packets[k]
        self._seen_packets[seen_key] = timestamp

        flow = self.flow_table.get_or_create(five_tuple, timestamp)
        payload_len = max(0, len(raw_packet) - 54)
        bigram_text = packet_to_bigram(raw_packet, self.payload_max_bytes)
        src_ids, seg_ids = tokenize_bigram(
            bigram_text, self.tokenizer, CLS_TOKEN, self.seq_length)
        return {"five_tuple": five_tuple, "flow": flow,
                "payload_len": payload_len, "src_ids": src_ids,
                "seen_key": seen_key}

    def _postprocess(self, pre, probs, pred_class, pre_ms, inf_ms):
        probs_list = probs.tolist() if hasattr(probs, 'tolist') else list(probs)
        pred = PacketPred(
            timestamp=0, flow_id=pre["flow"].flow_id, packet_index=0,
            packet_len=pre["payload_len"], probs=probs_list,
            predicted_class=pred_class, preprocess_ms=pre_ms,
            inference_ms=inf_ms)
        self.flow_table.add_packet(pre["flow"].flow_id, pred)
        flow = pre["flow"]
        if not flow.alarmed:
            triggered = check_alarm(flow, self.alarm_strategy,
                                    self.alarm_N, self.alarm_theta,
                                    self.mining_classes)
            if triggered:
                conf = max(probs_list[mc] for mc in self.mining_classes
                          if mc < len(probs_list))
                self.flow_table.mark_alarmed(
                    flow.flow_id, len(flow.packets) - 1, time.time(), conf)
        self.logger.log_packet(pred)
        self.stats.record_packet(pre_ms, inf_ms)

    def run_live(self, interface: str):
        """在线: 原生 AF_PACKET socket → 批量推理 (零依赖, 零解析)"""
        buf_mb = self.config['capture'].get('buffer_mb', TCPDUMP_BUFFER_MB)

        # 打开原生 AF_PACKET socket: 直接收 L2 帧, 不经过任何解析
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.ntohs(0x0003))  # ETH_P_ALL
        sock.bind((interface, 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF,
                        buf_mb * 1024 * 1024)
        sock.settimeout(1.0)  # 每秒超时, 检查 running 标志 + flush buffer

        self.running = True
        print(f"[Detector] AF_PACKET socket on {interface} (buf={buf_mb}MB)")
        print(f"[Detector] Batch size={BATCH_SIZE} timeout={BATCH_TIMEOUT}s")
        print(f"[Detector] Strategy={self.alarm_strategy} "
              f"N={self.alarm_N} theta={self.alarm_theta}")

        Path("/app/logs/.detector_ready").touch()
        print("[Detector] READY", flush=True)

        try:
            while self.running:
                try:
                    raw = sock.recv(65535)
                except socket.timeout:
                    self.batch_buffer.flush()
                    continue

                timestamp = time.time()
                self.stats.record_received()

                pre = self._preprocess(raw, timestamp)
                if pre is None:
                    continue

                if self.batch_buffer.add(pre, time.perf_counter()):
                    self.batch_buffer.flush()

                if self.batch_buffer.needs_flush():
                    self.batch_buffer.flush()

                if time.time() - self.last_cleanup > 60:
                    cleaned = self.flow_table.cleanup_stale(time.time())
                    self.logger.log_flows_batch(cleaned)
                    self.last_cleanup = time.time()
        finally:
            sock.close()
            self.batch_buffer.flush()

    def run_live_scapy(self, interface: str):
        """在线: Scapy sniff + 批量推理 (兼容备用)"""
        from scapy.all import sniff, conf

        self.running = True
        conf.bufsize = 256 * 1024 * 1024
        bpf_filter = self.config['capture'].get('filter', 'tcp or udp')

        print(f"[Detector] Scapy capture on {interface} (buf=256MB)")

        def packet_callback(pkt):
            if not self.running:
                return False
            try:
                timestamp = time.time()
                raw = bytes(pkt)
                self.stats.record_received()
                pre = self._preprocess(raw, timestamp)
                if pre is None:
                    return
                if self.batch_buffer.add(pre, time.perf_counter()):
                    self.batch_buffer.flush()
                if self.batch_buffer.needs_flush():
                    self.batch_buffer.flush()
                if time.time() - self.last_cleanup > 60:
                    cleaned = self.flow_table.cleanup_stale(time.time())
                    self.logger.log_flows_batch(cleaned)
                    self.last_cleanup = time.time()
            except Exception as e:
                print(f"[Error] {e}", file=sys.stderr)
                self.stats.record_dropped()

        Path("/app/logs/.detector_ready").touch()
        print("[Detector] READY", flush=True)
        while self.running:
            sniff(iface=interface, filter=bpf_filter, prn=packet_callback,
                  store=False, timeout=1)
            self.batch_buffer.flush()

    def run_offline(self, pcap_path: str):
        from scapy.all import rdpcap
        self.running = True
        print(f"[Detector] Reading PCAP: {pcap_path}")
        packets = rdpcap(pcap_path)
        print(f"[Detector] Total packets: {len(packets)}")
        t0 = time.time()
        for i, pkt in enumerate(packets):
            if not self.running:
                break
            try:
                timestamp = float(pkt.time)
                raw = bytes(pkt)
                self.stats.record_received()
                pre = self._preprocess(raw, timestamp)
                if pre is None:
                    continue
                if self.batch_buffer.add(pre, time.perf_counter()):
                    self.batch_buffer.flush()
                if (i + 1) % self.log_interval == 0:
                    print(f"[Progress] {i+1}/{len(packets)}")
            except Exception as e:
                print(f"[Error] packet {i}: {e}", file=sys.stderr)
                self.stats.record_dropped()
        self.batch_buffer.flush()
        cleaned = self.flow_table.cleanup_stale(time.time(), force=True)
        self.logger.log_flows_batch(cleaned)
        elapsed = time.time() - t0
        stats = self.stats.flow_stats(self.flow_table)
        stats["offline_elapsed_seconds"] = round(elapsed, 2)
        self.logger.log_system(stats)
        print(f"\n[Detector] Done. {stats['packets_processed']} pkts, "
              f"{stats['alarmed_flows']} alarmed, {elapsed:.1f}s")

    def shutdown(self):
        print("\n[Detector] Shutting down...")
        self.running = False
        self.batch_buffer.flush()
        cleaned = self.flow_table.cleanup_stale(time.time(), force=True)
        self.logger.log_flows_batch(cleaned)
        stats = self.stats.flow_stats(self.flow_table)
        self.logger.log_system(stats)
        print(f"[Detector] Final: {stats}")


def main():
    parser = argparse.ArgumentParser(description="Plan3 LPD-Miner Detector")
    parser.add_argument("--config", default="/app/configs/detector_config.yaml")
    parser.add_argument("--mode", choices=["live", "live-scapy", "offline"], default="offline",
                        help="live=tcpdump pipe, live-scapy=Scapy, offline=pcap file")
    parser.add_argument("--interface", default="eth0")
    parser.add_argument("--pcap", default=None)
    args = parser.parse_args()
    detector = Detector(args.config)

    def handler(sig, frame):
        detector.shutdown()
        sys.exit(0)
    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)

    if args.mode == "live":
        detector.run_live(args.interface)
    elif args.mode == "live-scapy":
        detector.run_live_scapy(args.interface)
    elif args.mode == "offline":
        detector.run_offline(args.pcap)


if __name__ == "__main__":
    main()
