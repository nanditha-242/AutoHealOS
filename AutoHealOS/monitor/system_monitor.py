from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil


class SystemMonitor:
    """Collects point-in-time system resource metrics."""

    def __init__(self) -> None:
        # Prime the system CPU measurement timer so subsequent calls calculate
        # CPU usage over the actual elapsed time without an immediate double-call.
        psutil.cpu_percent(interval=None)

    def collect_metrics(self, process_count: int) -> dict[str, Any]:

        anchor = str(Path.home().anchor or Path.cwd().anchor or Path.cwd())
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(anchor)

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cpu_percent": round(psutil.cpu_percent(interval=None), 2),
            "memory_percent": round(memory.percent, 2),
            "memory_used_mb": round(memory.used / (1024 * 1024), 2),
            "memory_available_mb": round(memory.available / (1024 * 1024), 2),
            "disk_percent": round(disk.percent, 2),
            "disk_used_gb": round(disk.used / (1024 * 1024 * 1024), 2),
            "disk_free_gb": round(disk.free / (1024 * 1024 * 1024), 2),
            "process_count": process_count,
        }
