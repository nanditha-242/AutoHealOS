from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class ThresholdConfig:
    cpu_warning: float = 85.0
    memory_critical: float = 90.0
    process_cpu_abnormal: float = 15.0
    process_memory_abnormal: float = 25.0
    cpu_spike_sigma: float = 2.0
    child_process_burst: float = 6.0
    process_restart_burst: float = 4.0
    network_connection_abnormal: float = 12.0
    multi_signal_min: float = 2.0


class ThresholdManager:
    """Builds dynamic thresholds from policy defaults and live trends."""

    def __init__(self, config: ThresholdConfig | None = None) -> None:
        self.config = config or ThresholdConfig()

    def current_thresholds(self, profile: dict[str, Any]) -> dict[str, float]:
        thresholds = asdict(self.config)
        cpu_profile = profile.get("cpu", {})
        memory_profile = profile.get("memory", {})

        thresholds["cpu_warning"] = round(
            min(
                95.0,
                max(
                    thresholds["cpu_warning"],
                    float(cpu_profile.get("average", 0.0)) + max(10.0, float(cpu_profile.get("stddev", 0.0)) * 2),
                ),
            ),
            2,
        )
        thresholds["memory_critical"] = round(
            min(
                97.0,
                max(
                    thresholds["memory_critical"],
                    float(memory_profile.get("average", 0.0))
                    + max(8.0, float(memory_profile.get("stddev", 0.0)) * 2),
                ),
            ),
            2,
        )
        thresholds["process_cpu_abnormal"] = round(
            float(self.config.process_cpu_abnormal),
            2,
        )
        return thresholds
