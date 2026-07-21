"""
Plan3 Detector - 批处理缓冲器
攒包 → 批量预处理 → 批量推理 → 分发到流表/告警
"""
import time
import torch
import numpy as np
from typing import List, Tuple


class BatchBuffer:
    """包缓冲器：sniff callback 极轻量入队，批量推理"""

    def __init__(self, detector, batch_size: int = 32,
                 batch_timeout: float = 0.1):
        """
        Args:
            detector: Detector 实例 (需有 model, embedding, preprocess 等方法)
            batch_size: 攒够多少包触发推理
            batch_timeout: 超时秒数 (防止低流量时无限等待)
        """
        self.detector = detector
        self.batch_size = batch_size
        self.batch_timeout = batch_timeout

        self._packets: List[Tuple[bytes, float]] = []  # [(raw, ts), ...]
        self._last_flush = time.time()

        self.total_batches = 0
        self.total_packets = 0

    def feed(self, raw_packet: bytes, timestamp: float) -> bool:
        """
        sniff callback: 仅入队，不做任何处理。
        返回 True 如果触发了 flush。
        """
        self._packets.append((raw_packet, timestamp))
        if len(self._packets) >= self.batch_size:
            self.flush()
            return True
        return False

    def should_flush(self) -> bool:
        """定时器检查: 是否超时应强制推理"""
        return (len(self._packets) > 0 and
                time.time() - self._last_flush > self.batch_timeout)

    def flush(self):
        """批量推理队列中所有包"""
        if not self._packets:
            return

        raws, timestamps = zip(*self._packets)
        n = len(raws)
        self.total_batches += 1
        self.total_packets += n

        # ── Step 1: 批量预处理 ──
        src_ids_list = []
        seg_ids_list = []
        for raw in raws:
            src, seg = self._batch_preprocess_one(raw)
            src_ids_list.append(src)
            seg_ids_list.append(seg)

        # ── Step 2: 批量 Word2Vec lookup ──
        t0 = time.perf_counter()
        token_tensor = torch.LongTensor(src_ids_list).to(self.detector.device)
        embs = self.detector.embedding.lookup(token_tensor)  # [B, L, D]
        pre_ms = (time.perf_counter() - t0) * 1000

        # ── Step 3: 批量模型推理 ──
        t1 = time.perf_counter()
        with torch.no_grad():
            probs, _ = self.detector.model.model(embs)
        inf_ms = (time.perf_counter() - t1) * 1000
        probs_np = probs.cpu().numpy()

        # ── Step 4: 逐流分发 ──
        for i, (raw, ts) in enumerate(zip(raws, timestamps)):
            prob = probs_np[i]
            pred_class = int(np.argmax(prob))

            # 分配预处理/推理耗时 (均值)
            per_pre = pre_ms / n
            per_inf = inf_ms / n

            self._distribute_result(raw, ts, prob, pred_class, per_pre, per_inf)

        self._packets.clear()
        self._last_flush = time.time()

    def _batch_preprocess_one(self, raw: bytes):
        """单包预处理: 供 batch 循环调用"""
        from preprocess import packet_to_bigram, tokenize_bigram
        bigram = packet_to_bigram(raw, self.detector.payload_max_bytes)
        src, seg = tokenize_bigram(
            bigram, self.detector.tokenizer,
            self.detector._cls_token if hasattr(self.detector, '_cls_token') else "[CLS]",
            self.detector.seq_length
        )
        return src, seg

    def _distribute_result(self, raw: bytes, ts: float,
                           probs: np.ndarray, pred_class: int,
                           pre_ms: float, inf_ms: float):
        """将单个包的推理结果分发到流表/告警/日志"""
        d = self.detector

        # 五元组
        from flow_tracker import extract_5tuple, extract_payload_len, PacketPred
        five_tuple = extract_5tuple(raw)
        if five_tuple is None:
            d.stats.record_dropped()
            return

        d.stats.record_received()

        # 流表
        flow = d.flow_table.get_or_create(five_tuple, ts)
        payload_len = extract_payload_len(raw)

        pred = PacketPred(
            timestamp=ts, flow_id=flow.flow_id,
            packet_index=0, packet_len=payload_len,
            probs=probs.tolist(), predicted_class=pred_class,
            preprocess_ms=pre_ms, inference_ms=inf_ms,
        )
        d.flow_table.add_packet(flow.flow_id, pred)

        # 告警
        if not flow.alarmed:
            from alarm import check_alarm
            mining_classes = d.mining_classes if hasattr(d, 'mining_classes') else [d.mining_class]
            triggered = check_alarm(
                flow, d.alarm_strategy, d.alarm_N, d.alarm_theta,
                mining_classes,
            )
            if triggered:
                conf = max(float(probs[mc]) for mc in mining_classes)
                d.flow_table.mark_alarmed(
                    flow.flow_id, len(flow.packets) - 1, ts, conf,
                )

        # 日志
        d.logger.log_packet(pred)
        d.stats.record_packet(pre_ms, inf_ms)
