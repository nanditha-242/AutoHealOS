from __future__ import annotations

import math
import os
from typing import Any

import psutil

from analysis.resource_profiler import ResourceProfiler


class AnomalyDetector:
    """Detects system and process anomalies using rules and short-term history."""

    def __init__(self) -> None:
        self._hung_counters: dict[int, int] = {}
        self._critical_process_seen: set[str] = set()
        self._critical_process_missing_counts: dict[str, int] = {}

    @staticmethod
    def _is_valid_numeric(val: Any) -> bool:
        if val is None or isinstance(val, bool):
            return False
        if not isinstance(val, (int, float)):
            try:
                val = float(val)
            except (ValueError, TypeError):
                return False
        return not (math.isnan(val) or math.isinf(val)) and val >= 0.0

    def detect(
        self,
        system_metrics: dict[str, Any],
        processes: list[dict[str, Any]],
        thresholds: dict[str, float],
        profiler: ResourceProfiler,
    ) -> list[dict[str, Any]]:
        anomalies: list[dict[str, Any]] = []

        timestamp = str(system_metrics.get("timestamp") or "")

        sys_cpu = (
            float(system_metrics.get("cpu_percent") or 0.0)
            if self._is_valid_numeric(system_metrics.get("cpu_percent"))
            else 0.0
        )
        sys_mem = (
            float(system_metrics.get("memory_percent") or 0.0)
            if self._is_valid_numeric(system_metrics.get("memory_percent"))
            else 0.0
        )

        cpu_warning = float(thresholds.get("cpu_warning", 85.0))
        memory_critical = float(thresholds.get("memory_critical", 90.0))

        if sys_cpu >= cpu_warning:
            anomalies.append(
                self._make_system_anomaly(
                    timestamp=timestamp,
                    category="system_cpu_high",
                    severity="warning",
                    threat_level="High",
                    reason=f"System CPU usage reached {sys_cpu}% (threshold {cpu_warning}%).",
                    message=f"System CPU usage reached {sys_cpu}% (threshold {cpu_warning}%).",
                    details={"cpu_percent": sys_cpu},
                )
            )

        if sys_mem >= memory_critical:
            anomalies.append(
                self._make_system_anomaly(
                    timestamp=timestamp,
                    category="system_memory_critical",
                    severity="critical",
                    threat_level="Critical",
                    reason=f"System memory usage reached {sys_mem}% (threshold {memory_critical}%).",
                    message=f"System memory usage reached {sys_mem}% (threshold {memory_critical}%).",
                    details={"memory_percent": sys_mem},
                )
            )

        profile = profiler.build_profile()
        cpu_profile = profile.get("cpu", {})
        spike_score = float(cpu_profile.get("spike_score") or 0.0)
        cpu_spike_sigma = float(thresholds.get("cpu_spike_sigma", 2.0))
        if spike_score >= cpu_spike_sigma:
            anomalies.append(
                self._make_system_anomaly(
                    timestamp=timestamp,
                    category="cpu_spike",
                    severity="warning",
                    threat_level="Medium",
                    reason=f"CPU spike detected with score {spike_score} against rolling average {cpu_profile.get('average', 0.0)}%.",
                    message=(
                        f"CPU spike detected with score {spike_score} "
                        f"against rolling average {cpu_profile.get('average', 0.0)}%."
                    ),
                    details=cpu_profile,
                )
            )

        self._check_critical_processes(system_metrics, processes, anomalies)

        active_pids: set[int] = set()
        per_process_anomalies: dict[int, list[dict[str, Any]]] = {}

        process_cpu_threshold = float(thresholds.get("process_cpu_abnormal", 15.0))
        process_mem_threshold = float(thresholds.get("process_memory_abnormal", 25.0))
        child_burst_threshold = int(thresholds.get("child_process_burst", 6.0))
        restart_burst_threshold = int(thresholds.get("process_restart_burst", 4.0))
        net_conn_threshold = int(thresholds.get("network_connection_abnormal", 12.0))

        for process in processes:
            try:
                pid = int(process.get("pid") or 0)
            except (ValueError, TypeError):
                continue
            if pid <= 0:
                continue

            active_pids.add(pid)
            name = str(process.get("name") or f"PID_{pid}")
            process_profile = profiler.process_profile(pid)
            spawn_profile = profiler.process_spawn_profile(
                str(process.get("process_signature") or name)
            )
            helper_process = bool(process.get("helper_process"))
            trust_level = str(process.get("trust_level") or "unknown").lower()

            try:
                same_executable_count = int(process.get("same_executable_count") or 1)
            except (ValueError, TypeError):
                same_executable_count = 1

            raw_cpu = process.get("cpu_percent")
            is_valid_cpu = self._is_valid_numeric(raw_cpu)
            cpu_val = float(raw_cpu) if is_valid_cpu else 0.0

            raw_mem = process.get("memory_percent")
            is_valid_mem = self._is_valid_numeric(raw_mem)
            mem_val = float(raw_mem) if is_valid_mem else 0.0

            raw_mem_mb = process.get("memory_mb")
            is_valid_mem_mb = self._is_valid_numeric(raw_mem_mb)
            mem_mb = float(raw_mem_mb) if is_valid_mem_mb else 0.0

            try:
                child_count = int(process.get("child_count") or 0)
            except (ValueError, TypeError):
                child_count = 0

            try:
                established_conn = int(process.get("established_connection_count") or 0)
            except (ValueError, TypeError):
                established_conn = 0

            try:
                remote_endpoints = int(process.get("remote_endpoint_count") or 0)
            except (ValueError, TypeError):
                remote_endpoints = 0

            # 1. Abnormal Process CPU
            if is_valid_cpu and cpu_val >= process_cpu_threshold:
                cpu_threat = "High" if cpu_val >= 70.0 else "Medium"
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="process_cpu_abnormal",
                    severity="warning",
                    threat_level=cpu_threat,
                    reason=f"CPU usage {cpu_val}% exceeded abnormal threshold {process_cpu_threshold}%.",
                    process=process,
                    message=f"Process {name} ({pid}) is consuming {cpu_val}% CPU.",
                    details=process_profile,
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 2. Untrusted process high CPU
            if is_valid_cpu and trust_level == "suspicious" and cpu_val >= max(
                process_cpu_threshold * 0.6, 35.0
            ):
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="untrusted_process_high_cpu",
                    severity="critical",
                    threat_level="Critical",
                    reason=f"Suspicious process identity running with abnormal CPU usage ({cpu_val}%).",
                    process=process,
                    message=f"Suspicious process {name} ({pid}) is using {cpu_val}% CPU.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 3. Abnormal Process Memory (percentage comparison)
            if is_valid_mem and mem_val >= process_mem_threshold:
                mem_threat = "Critical" if mem_val >= 50.0 else "High"
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="process_memory_abnormal",
                    severity="critical",
                    threat_level=mem_threat,
                    reason=f"Memory usage {mem_val}% exceeded abnormal threshold {process_mem_threshold}%.",
                    process=process,
                    message=f"Process {name} ({pid}) is consuming {mem_val}% memory.",
                    details=process_profile,
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 3b. Abnormal Process Memory in MB (if configured)
            if "process_memory_mb_abnormal" in thresholds:
                mb_threshold = float(thresholds["process_memory_mb_abnormal"])
                if is_valid_mem_mb and mem_mb >= mb_threshold:
                    anomaly = self._make_process_anomaly(
                        timestamp=timestamp,
                        category="process_memory_mb_abnormal",
                        severity="critical",
                        threat_level="High",
                        reason=f"Memory usage {mem_mb} MB exceeded abnormal threshold {mb_threshold} MB.",
                        process=process,
                        message=f"Process {name} ({pid}) is consuming {mem_mb} MB memory.",
                        details=process_profile,
                    )
                    anomalies.append(anomaly)
                    per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 4. Untrusted process high memory
            if is_valid_mem and trust_level == "suspicious" and mem_val >= max(
                process_mem_threshold, 12.0
            ):
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="untrusted_process_high_memory",
                    severity="critical",
                    threat_level="Critical",
                    reason=f"Suspicious process identity running with abnormal memory usage ({mem_val}%).",
                    process=process,
                    message=f"Suspicious process {name} ({pid}) is using {mem_val}% memory.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 5. Suspicious process identity / path traits
            if process.get("location_risk") == "suspicious" or process.get("name_risk") == "suspicious":
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="suspicious_process_identity",
                    severity="critical",
                    threat_level="High",
                    reason="Process executable is running from an untrusted illicit path or masquerading as system binary.",
                    process=process,
                    message=f"Process {name} ({pid}) is running with suspicious identity or path traits.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 6. Excessive child processes
            if (
                child_count >= child_burst_threshold
                and trust_level not in {"system", "known"}
                and not helper_process
            ):
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="excessive_child_processes",
                    severity="warning",
                    threat_level="Medium",
                    reason=f"Process owns {child_count} child processes (threshold {child_burst_threshold}).",
                    process=process,
                    message=f"Process {name} ({pid}) spawned or owns {child_count} child processes.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 7. Rapid process restart burst
            starts_last_min = int(spawn_profile.get("starts_last_minute") or 0)
            if (
                starts_last_min >= restart_burst_threshold
                and not helper_process
                and same_executable_count <= 2
            ):
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="process_restart_burst",
                    severity="warning",
                    threat_level="Medium",
                    reason=f"Process restarted {starts_last_min} times in the last minute (threshold {restart_burst_threshold}).",
                    process=process,
                    message=f"Process {name} ({pid}) restarted or respawned {starts_last_min} times in the last minute.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 8. Unusual network activity
            max_conns = max(established_conn, remote_endpoints)
            if max_conns >= net_conn_threshold:
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="unusual_network_activity",
                    severity="warning",
                    threat_level="Medium",
                    reason=f"Process has {remote_endpoints} remote endpoints and {established_conn} connections (threshold {net_conn_threshold}).",
                    process=process,
                    message=f"Process {name} ({pid}) has unusual network activity with {remote_endpoints} remote endpoints.",
                    details={**process_profile, **spawn_profile},
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

            # 9. Hung or zombie process
            if self._looks_hung(process, process_profile):
                status_str = str(process.get("status") or "unknown")
                anomaly = self._make_process_anomaly(
                    timestamp=timestamp,
                    category="hung_process",
                    severity="critical",
                    threat_level="Critical",
                    reason=f"Process is unresponsive or in hung status ({status_str}) across multiple samples.",
                    process=process,
                    message=f"Process {name} ({pid}) appears hung with status {status_str}.",
                    details=process_profile,
                )
                anomalies.append(anomaly)
                per_process_anomalies.setdefault(pid, []).append(anomaly)

        # 10. Multi-signal process risk
        multi_signal_min = int(thresholds.get("multi_signal_min", 2.0))
        process_by_pid = {
            int(process.get("pid") or 0): process
            for process in processes
            if int(process.get("pid") or 0) > 0
        }
        for pid, process_anomalies in per_process_anomalies.items():
            categories = sorted({anomaly["category"] for anomaly in process_anomalies})
            if len(categories) < multi_signal_min:
                continue

            process = process_by_pid.get(pid)
            if not process:
                continue
            name = str(process.get("name") or f"PID_{pid}")
            anomalies.append(
                self._make_process_anomaly(
                    timestamp=timestamp,
                    category="multi_signal_process_risk",
                    severity="critical",
                    threat_level="Critical",
                    reason=f"Process triggered {len(categories)} concurrent suspicious signals: {', '.join(categories)}.",
                    process=process,
                    message=(
                        f"Process {name} ({pid}) triggered multiple suspicious signals: "
                        f"{', '.join(categories)}."
                    ),
                    details={
                        **profiler.process_profile(pid),
                        "signals": categories,
                        "signal_count": len(categories),
                    },
                )
            )

        stale_pids = [pid for pid in self._hung_counters if pid not in active_pids]
        for pid in stale_pids:
            del self._hung_counters[pid]

        return anomalies

    def _check_critical_processes(
        self,
        system_metrics: dict[str, Any],
        processes: list[dict[str, Any]],
        anomalies: list[dict[str, Any]],
    ) -> None:
        critical_names = self._critical_process_names()
        present_names = {str(process.get("name") or "").lower() for process in processes}
        timestamp = str(system_metrics.get("timestamp") or "")

        for name in critical_names:
            if name in present_names:
                self._critical_process_seen.add(name)
                self._critical_process_missing_counts.pop(name, None)
                continue

            if name not in self._critical_process_seen:
                continue

            self._critical_process_missing_counts[name] = (
                self._critical_process_missing_counts.get(name, 0) + 1
            )
            if self._critical_process_missing_counts[name] >= 2:
                anomalies.append(
                    self._make_process_anomaly(
                        timestamp=timestamp,
                        category="critical_service_missing",
                        severity="critical",
                        threat_level="Critical",
                        reason=f"Critical system service {name} is missing from recent process samples.",
                        process={
                            "pid": 0,
                            "name": name,
                            "cpu_percent": 0.0,
                            "memory_percent": 0.0,
                            "memory_mb": 0.0,
                            "status": "missing",
                            "cmdline": [],
                        },
                        message=f"Critical process {name} is missing from recent monitoring samples.",
                        details={"missing_cycles": self._critical_process_missing_counts[name]},
                    )
                )

    def _critical_process_names(self) -> set[str]:
        if os.name == "nt":
            return {"explorer.exe", "svchost.exe", "services.exe", "lsass.exe"}
        return set()

    def _looks_hung(self, process: dict[str, Any], process_profile: dict[str, float]) -> bool:
        try:
            pid = int(process.get("pid") or 0)
        except (ValueError, TypeError):
            return False
        if pid <= 0:
            return False

        status = str(process.get("status") or "").lower()
        suspicious_statuses = {
            str(psutil.STATUS_ZOMBIE).lower(),
            str(getattr(psutil, "STATUS_DEAD", "dead")).lower(),
            "zombie",
            "dead",
        }

        if os.name != "nt":
            suspicious_statuses.add("disk-sleep")

        if status not in suspicious_statuses:
            self._hung_counters.pop(pid, None)
            return False

        if process_profile.get("samples", 0) < 3:
            return False

        self._hung_counters[pid] = self._hung_counters.get(pid, 0) + 1
        return self._hung_counters[pid] >= 3

    def _make_system_anomaly(
        self,
        timestamp: str,
        category: str,
        severity: str,
        message: str,
        details: dict[str, Any],
        threat_level: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        resolved_threat_level = threat_level or ("Critical" if severity == "critical" else "Medium")
        resolved_reason = reason or message
        return {
            "timestamp": timestamp,
            "entity_type": "system",
            "entity_id": "system",
            "category": category,
            "severity": severity,
            "threat_level": resolved_threat_level,
            "message": message,
            "reason": resolved_reason,
            "details": {
                **details,
                "threat_level": resolved_threat_level,
                "threat_risk": resolved_threat_level.lower(),
                "reason": resolved_reason,
            },
        }

    def _make_process_anomaly(
        self,
        timestamp: str,
        category: str,
        severity: str,
        process: dict[str, Any],
        message: str,
        details: dict[str, Any],
        threat_level: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        resolved_threat_level = threat_level or (
            "Critical" if severity == "critical" else "High" if "high" in category else "Medium"
        )
        resolved_reason = reason or message

        try:
            pid = int(process.get("pid") or 0)
        except (ValueError, TypeError):
            pid = 0

        name = str(process.get("name") or "unknown")

        raw_cpu = process.get("cpu_percent")
        cpu_val = float(raw_cpu) if self._is_valid_numeric(raw_cpu) else 0.0

        raw_mem = process.get("memory_percent")
        mem_val = float(raw_mem) if self._is_valid_numeric(raw_mem) else 0.0

        raw_mem_mb = process.get("memory_mb")
        mem_mb = float(raw_mem_mb) if self._is_valid_numeric(raw_mem_mb) else 0.0

        status = str(process.get("status") or "unknown")
        cmdline = process.get("cmdline") or []

        return {
            "timestamp": timestamp,
            "entity_type": "process",
            "entity_id": str(pid),
            "category": category,
            "severity": severity,
            "threat_level": resolved_threat_level,
            "message": message,
            "reason": resolved_reason,
            "details": {
                **details,
                "pid": pid,
                "name": name,
                "cpu_percent": cpu_val,
                "memory_percent": mem_val,
                "memory_mb": mem_mb,
                "status": status,
                "cmdline": cmdline,
                "threat_level": resolved_threat_level,
                "threat_risk": resolved_threat_level.lower(),
                "reason": resolved_reason,
            },
        }
