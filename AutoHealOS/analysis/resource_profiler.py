from __future__ import annotations

from collections import deque
from statistics import mean, pstdev
import time
from typing import Any


class ResourceProfiler:
    """Maintains rolling history and derives trend information."""

    def __init__(self, history_size: int = 180) -> None:
        self.history_size = history_size
        self.cpu_history: deque[float] = deque(maxlen=history_size)
        self.memory_history: deque[float] = deque(maxlen=history_size)
        self.disk_history: deque[float] = deque(maxlen=history_size)
        self.metric_history: deque[dict[str, Any]] = deque(maxlen=history_size)
        self.process_history: dict[int, deque[dict[str, float]]] = {}
        self.process_start_history: dict[str, deque[float]] = {}
        self._seen_process_instances: set[tuple[int, str]] = set()
        self._last_cycle_start_counts: dict[str, int] = {}

    def record(self, system_metrics: dict[str, Any], processes: list[dict[str, Any]]) -> None:
        sample_time = time.monotonic()
        try:
            sys_cpu = float(system_metrics.get("cpu_percent") or 0.0)
        except (ValueError, TypeError):
            sys_cpu = 0.0
        try:
            sys_mem = float(system_metrics.get("memory_percent") or 0.0)
        except (ValueError, TypeError):
            sys_mem = 0.0
        try:
            sys_disk = float(system_metrics.get("disk_percent") or 0.0)
        except (ValueError, TypeError):
            sys_disk = 0.0

        self.cpu_history.append(sys_cpu)
        self.memory_history.append(sys_mem)
        self.disk_history.append(sys_disk)
        self.metric_history.append(
            {
                "timestamp": system_metrics.get("timestamp"),
                "cpu_percent": sys_cpu,
                "memory_percent": sys_mem,
                "disk_percent": sys_disk,
            }
        )

        active_pids = set()
        active_instances: set[tuple[int, str]] = set()
        active_signatures: set[str] = set()
        cycle_start_counts: dict[str, int] = {}
        for process in processes:
            try:
                pid = int(process.get("pid") or 0)
            except (ValueError, TypeError):
                continue
            if pid <= 0:
                continue

            active_pids.add(pid)
            signature = str(process.get("process_signature") or process.get("name") or "unknown").lower()
            instance_key = (pid, str(process.get("started_at") or "unknown"))
            active_instances.add(instance_key)
            active_signatures.add(signature)

            if instance_key not in self._seen_process_instances:
                start_bucket = self.process_start_history.setdefault(signature, deque(maxlen=24))
                start_bucket.append(sample_time)
                cycle_start_counts[signature] = cycle_start_counts.get(signature, 0) + 1

            try:
                raw_cpu = process.get("cpu_percent")
                proc_cpu = float(raw_cpu) if raw_cpu is not None else 0.0
            except (ValueError, TypeError):
                proc_cpu = 0.0

            try:
                raw_mem = process.get("memory_percent")
                proc_mem = float(raw_mem) if raw_mem is not None else 0.0
            except (ValueError, TypeError):
                proc_mem = 0.0

            bucket = self.process_history.setdefault(pid, deque(maxlen=30))
            bucket.append(
                {
                    "cpu_percent": proc_cpu,
                    "memory_percent": proc_mem,
                }
            )

        stale_pids = [pid for pid in self.process_history if pid not in active_pids]
        for pid in stale_pids:
            del self.process_history[pid]

        cutoff = sample_time - 300
        stale_signatures = []
        for signature, starts in self.process_start_history.items():
            while starts and starts[0] < cutoff:
                starts.popleft()
            if not starts and signature not in active_signatures:
                stale_signatures.append(signature)
        for signature in stale_signatures:
            del self.process_start_history[signature]

        self._seen_process_instances = active_instances
        self._last_cycle_start_counts = cycle_start_counts

    def build_profile(self) -> dict[str, Any]:
        return {
            "cpu": self._build_stat_block(list(self.cpu_history)),
            "memory": self._build_stat_block(list(self.memory_history)),
            "disk": self._build_stat_block(list(self.disk_history)),
        }

    def recent_history(self, limit: int = 60) -> list[dict[str, Any]]:
        return list(self.metric_history)[-limit:]

    def process_profile(self, pid: int) -> dict[str, float]:
        history = list(self.process_history.get(pid, []))
        cpu_values = [item["cpu_percent"] for item in history]
        memory_values = [item["memory_percent"] for item in history]

        return {
            "cpu_average": round(mean(cpu_values), 2) if cpu_values else 0.0,
            "cpu_stddev": round(pstdev(cpu_values), 2) if len(cpu_values) > 1 else 0.0,
            "memory_average": round(mean(memory_values), 2) if memory_values else 0.0,
            "memory_stddev": round(pstdev(memory_values), 2) if len(memory_values) > 1 else 0.0,
            "samples": len(history),
        }

    def process_spawn_profile(self, signature: str) -> dict[str, int]:
        normalized_signature = str(signature or "unknown").lower()
        starts = list(self.process_start_history.get(normalized_signature, []))
        now = time.monotonic()

        return {
            "starts_last_minute": sum(1 for start in starts if now - start <= 60),
            "starts_last_five_minutes": sum(1 for start in starts if now - start <= 300),
            "new_instances_in_cycle": self._last_cycle_start_counts.get(normalized_signature, 0),
        }

    def _build_stat_block(self, values: list[float]) -> dict[str, float]:
        if not values:
            return {
                "current": 0.0,
                "average": 0.0,
                "max": 0.0,
                "stddev": 0.0,
                "spike_score": 0.0,
            }

        current = float(values[-1])
        average = mean(values)
        stddev = pstdev(values) if len(values) > 1 else 0.0
        spike_score = 0.0 if stddev == 0 else max(0.0, (current - average) / max(stddev, 1.0))

        return {
            "current": round(current, 2),
            "average": round(average, 2),
            "max": round(max(values), 2),
            "stddev": round(stddev, 2),
            "spike_score": round(spike_score, 2),
        }
