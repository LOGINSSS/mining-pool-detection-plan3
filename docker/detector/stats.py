"""
Plan3 Detector - 系统指标模块
CPU / RSS / 包统计
"""
import os
import time
import threading
from typing import Dict
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


class SystemStats:
    """系统性能统计"""

    def __init__(self):
        self.process = psutil.Process() if HAS_PSUTIL else None
        self.start_time = time.time()

        # 计数器
        self.packets_received: int = 0
        self.packets_processed: int = 0
        self.packets_dropped: int = 0

        # 时延累计 (用于计算百分位)
        self.preprocess_times: list = []
        self.inference_times: list = []
        self.end_to_end_times: list = []

        # CPU/RSS 采样
        self.cpu_samples: list = []
        self.rss_samples: list = []

        self._lock = threading.Lock()

    def record_packet(self,
                       preprocess_ms: float,
                       inference_ms: float) -> None:
        """记录一个包的处理时延"""
        with self._lock:
            self.packets_processed += 1
            self.preprocess_times.append(preprocess_ms)
            self.inference_times.append(inference_ms)
            self.end_to_end_times.append(preprocess_ms + inference_ms)

            # 限制采样数量
            max_samples = 100000
            if len(self.preprocess_times) > max_samples:
                self.preprocess_times = self.preprocess_times[-max_samples:]
                self.inference_times = self.inference_times[-max_samples:]
                self.end_to_end_times = self.end_to_end_times[-max_samples:]

    def record_received(self) -> None:
        with self._lock:
            self.packets_received += 1

    def record_dropped(self) -> None:
        with self._lock:
            self.packets_dropped += 1

    def sample_system(self) -> None:
        """采样当前 CPU/RSS"""
        if self.process:
            try:
                self.cpu_samples.append(self.process.cpu_percent())
                rss_mb = self.process.memory_info().rss / (1024 * 1024)
                self.rss_samples.append(rss_mb)
            except Exception:
                pass

    def snapshot(self) -> Dict:
        """获取当前统计快照"""
        import numpy as np
        with self._lock:
            elapsed = time.time() - self.start_time
            result = {
                "elapsed_seconds": round(elapsed, 2),
                "packets_received": self.packets_received,
                "packets_processed": self.packets_processed,
                "packets_dropped": self.packets_dropped,
                "processed_pps": round(
                    self.packets_processed / max(elapsed, 0.001), 2),
                "drop_rate": round(
                    self.packets_dropped / max(self.packets_received, 1), 4),
            }

            # 时延百分位
            if self.preprocess_times:
                arr = np.array(self.preprocess_times)
                result["preprocess_p50_ms"] = round(np.percentile(arr, 50), 4)
                result["preprocess_p95_ms"] = round(np.percentile(arr, 95), 4)
                result["preprocess_p99_ms"] = round(np.percentile(arr, 99), 4)

            if self.inference_times:
                arr = np.array(self.inference_times)
                result["inference_p50_ms"] = round(np.percentile(arr, 50), 4)
                result["inference_p95_ms"] = round(np.percentile(arr, 95), 4)
                result["inference_p99_ms"] = round(np.percentile(arr, 99), 4)

            if self.end_to_end_times:
                arr = np.array(self.end_to_end_times)
                result["e2e_p50_ms"] = round(np.percentile(arr, 50), 4)
                result["e2e_p95_ms"] = round(np.percentile(arr, 95), 4)
                result["e2e_p99_ms"] = round(np.percentile(arr, 99), 4)

            # CPU/RSS
            if self.cpu_samples:
                result["cpu_mean_pct"] = round(np.mean(self.cpu_samples), 2)
                result["cpu_peak_pct"] = round(np.max(self.cpu_samples), 2)
            if self.rss_samples:
                result["rss_mean_mb"] = round(np.mean(self.rss_samples), 2)
                result["rss_peak_mb"] = round(np.max(self.rss_samples), 2)

            return result

    def flow_stats(self, flow_table) -> Dict:
        """合并流表统计"""
        result = self.snapshot()
        result.update(flow_table.stats())
        return result
