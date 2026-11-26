from __future__ import annotations

import os
import time
from datetime import datetime
from typing import Any

import psutil


class ProcessInspector:
    """Inspects running processes and extracts resource usage details."""

    HELPER_MARKERS = (
        "--type=",
        "--utility-sub-type=",
        "--renderer",
        "--gpu",
        "-embedding",
        "/prefetch:",
        "comserver",
    )

    EXEMPT_PROCESS_NAMES = {
        "chrome",
        "chrome.exe",
        "explorer",
        "explorer.exe",
        "msedge",
        "msedge.exe",
        "firefox",
        "firefox.exe",
    }

    MASQUERADE_NAMES = {
        "svch0st.exe",
        "scvhost.exe",
        "exp1orer.exe",
        "crsss.exe",
        "lsaas.exe",
        "win1ogon.exe",
    }

    DOUBLE_EXTENSION_SUFFIXES = (
        ".pdf.exe",
        ".doc.exe",
        ".docx.exe",
        ".xls.exe",
        ".xlsx.exe",
        ".jpg.exe",
        ".png.exe",
        ".txt.exe",
        ".zip.exe",
    )

    WINDOWS_SYSTEM_ROOTS = tuple(
        filter(
            None,
            [
                os.environ.get("WINDIR"),
                os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "System32"),
                os.environ.get("ProgramFiles"),
                os.environ.get("ProgramFiles(x86)"),
                os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs"),
            ],
        )
    )

    POSIX_TRUSTED_ROOTS = (
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/opt",
        "/Applications",
    )

    SUSPICIOUS_PATH_MARKERS = (
        "\\recycle.bin\\",
        "\\$recycle.bin\\",
        "/.recycle.bin/",
    )

    def __init__(self) -> None:
        self._cpu_snapshots: dict[tuple[int, float], tuple[float, float]] = {}
        self._logical_cpu_count = max(psutil.cpu_count(logical=True) or 1, 1)

    def inspect_processes(self, limit: int | None = None) -> list[dict[str, Any]]:
        processes: list[dict[str, Any]] = []
        active_snapshot_keys: set[tuple[int, float]] = set()
        connection_stats = self._connection_stats()

        for proc in psutil.process_iter(
            [
                "pid",
                "name",
                "username",
                "status",
                "memory_percent",
                "memory_info",
                "cpu_times",
                "create_time",
                "cmdline",
                "ppid",
                "exe",
            ]
        ):
            try:
                proc_sample_time = time.monotonic()
                info = proc.info
                if not self._is_trackable_process(info):
                    continue

                memory_info = info.get("memory_info")
                cpu_times = info.get("cpu_times")
                cmdline = info.get("cmdline") or []
                executable = info.get("exe") or ""
                process_group_key = (executable or info.get("name") or "unknown").lower()
                create_time_raw = info.get("create_time")
                create_time = float(create_time_raw) if isinstance(create_time_raw, (int, float)) else 0.0
                pid = int(info.get("pid") or 0)
                if pid <= 0:
                    continue
                snapshot_key = (pid, create_time)
                active_snapshot_keys.add(snapshot_key)

                rss_bytes = getattr(memory_info, "rss", 0) if memory_info else 0
                if not isinstance(rss_bytes, (int, float)):
                    rss_bytes = 0
                memory_mb = round(rss_bytes / (1024 * 1024), 2)

                mem_pct_raw = info.get("memory_percent")
                memory_percent = round(float(mem_pct_raw), 2) if isinstance(mem_pct_raw, (int, float)) else 0.0

                status = info.get("status")
                status_str = status if isinstance(status, str) and status else "unknown"

                name = info.get("name")
                name_str = name if isinstance(name, str) and name else "unknown"

                network_profile = connection_stats.get(
                    pid,
                    {
                        "connection_count": 0,
                        "established_connection_count": 0,
                        "listening_port_count": 0,
                        "remote_endpoint_count": 0,
                    },
                )

                processes.append(
                    {
                        "pid": pid,
                        "parent_pid": info.get("ppid"),
                        "name": name_str,
                        "username": info.get("username") or "unknown",
                        "status": status_str,
                        "cpu_percent": self._cpu_percent(snapshot_key, cpu_times, proc_sample_time),
                        "memory_percent": memory_percent,
                        "memory_mb": memory_mb,
                        "rss_mb": memory_mb,
                        "started_at": (
                            datetime.fromtimestamp(create_time).isoformat()
                            if create_time
                            else None
                        ),
                        "cmdline": cmdline,
                        "executable": executable,
                        "process_group_key": process_group_key,
                        "process_signature": process_group_key,
                        **network_profile,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        stale_snapshot_keys = [key for key in self._cpu_snapshots if key not in active_snapshot_keys]
        for key in stale_snapshot_keys:
            del self._cpu_snapshots[key]

        pid_set = {int(process["pid"]) for process in processes}
        child_counts: dict[int, int] = {}
        group_counts: dict[str, int] = {}

        for process in processes:
            parent_pid = process.get("parent_pid")
            if isinstance(parent_pid, int) and parent_pid in pid_set:
                child_counts[parent_pid] = child_counts.get(parent_pid, 0) + 1
            group_key = str(process.get("process_group_key") or "unknown")
            group_counts[group_key] = group_counts.get(group_key, 0) + 1

        for process in processes:
            process["child_count"] = child_counts.get(int(process["pid"]), 0)
            process["same_executable_count"] = group_counts.get(str(process["process_group_key"]), 1)
            process.update(self._dependency_profile(process))
            process.update(self._trust_profile(process))
            process.pop("process_group_key", None)

        return self.rank_top_processes(processes, limit=limit)

    def rank_top_processes(
        self,
        processes: list[dict[str, Any]],
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Ranks processes by balancing top CPU and top memory (memory_mb) consumers."""
        if not processes:
            return []

        if limit is not None and limit <= 0:
            return []

        cpu_sorted = sorted(
            processes,
            key=lambda p: (
                float(p.get("cpu_percent") or 0.0),
                float(p.get("memory_mb") or 0.0),
            ),
            reverse=True,
        )

        mem_sorted = sorted(
            processes,
            key=lambda p: (
                float(p.get("memory_mb") or 0.0),
                float(p.get("cpu_percent") or 0.0),
            ),
            reverse=True,
        )

        ranked: list[dict[str, Any]] = []
        seen_pids: set[int] = set()
        total = len(processes)
        cpu_idx = 0
        mem_idx = 0

        while len(ranked) < total and (cpu_idx < total or mem_idx < total):
            while cpu_idx < total:
                proc = cpu_sorted[cpu_idx]
                cpu_idx += 1
                pid = int(proc["pid"])
                if pid not in seen_pids:
                    seen_pids.add(pid)
                    ranked.append(proc)
                    break

            if limit is not None and len(ranked) >= limit:
                break

            while mem_idx < total:
                proc = mem_sorted[mem_idx]
                mem_idx += 1
                pid = int(proc["pid"])
                if pid not in seen_pids:
                    seen_pids.add(pid)
                    ranked.append(proc)
                    break

            if limit is not None and len(ranked) >= limit:
                break

        return ranked

    _rank_processes = rank_top_processes

    def _cpu_percent(
        self,
        snapshot_key: tuple[int, float],
        cpu_times: Any,
        sample_time: float,
    ) -> float:
        if not cpu_times:
            return 0.0

        total_cpu_time = float(getattr(cpu_times, "user", 0.0)) + float(getattr(cpu_times, "system", 0.0))
        previous = self._cpu_snapshots.get(snapshot_key)
        self._cpu_snapshots[snapshot_key] = (total_cpu_time, sample_time)

        if not previous:
            return 0.0

        previous_total, previous_sample_time = previous
        elapsed = max(sample_time - previous_sample_time, 0.0)
        if elapsed <= 0:
            return 0.0

        cpu_percent = max(0.0, ((total_cpu_time - previous_total) / elapsed) * 100.0)
        normalized_cpu_percent = min(cpu_percent / self._logical_cpu_count, 100.0)
        return round(normalized_cpu_percent, 2)

    def _is_trackable_process(self, info: dict[str, Any]) -> bool:
        pid = int(info.get("pid") or 0)
        name = str(info.get("name") or "").strip().lower()
        return pid > 0 and name != "system idle process"

    def _connection_stats(self) -> dict[int, dict[str, int]]:
        stats_by_pid: dict[int, dict[str, int]] = {}

        try:
            for connection in psutil.net_connections(kind="inet"):
                pid = getattr(connection, "pid", None)
                if pid is None:
                    continue

                bucket = stats_by_pid.setdefault(
                    int(pid),
                    {
                        "connection_count": 0,
                        "established_connection_count": 0,
                        "listening_port_count": 0,
                        "remote_endpoint_count": 0,
                    },
                )
                bucket["connection_count"] += 1

                if getattr(connection, "raddr", None):
                    bucket["remote_endpoint_count"] += 1

                status = str(getattr(connection, "status", "") or "").upper()
                if status == "ESTABLISHED":
                    bucket["established_connection_count"] += 1
                if status == "LISTEN":
                    bucket["listening_port_count"] += 1
        except (psutil.AccessDenied, PermissionError, OSError):
            return {}

        return stats_by_pid

    def _dependency_profile(self, process: dict[str, Any]) -> dict[str, Any]:
        notes: list[str] = []
        cmdline = " ".join(str(part).lower() for part in process.get("cmdline") or [])
        child_count = int(process.get("child_count") or 0)
        same_executable_count = int(process.get("same_executable_count") or 1)
        cpu_percent = float(process.get("cpu_percent") or 0.0)
        memory_percent = float(process.get("memory_percent") or 0.0)

        process_name = str(process.get("name") or "").lower()
        helper_process = any(marker in cmdline for marker in self.HELPER_MARKERS)
        is_exempt_process = process_name in self.EXEMPT_PROCESS_NAMES

        if child_count > 0:
            notes.append(f"owns {child_count} child process(es)")
        if same_executable_count > 1:
            notes.append(f"shares executable with {same_executable_count - 1} sibling process(es)")
        if helper_process:
            notes.append("command line looks like an application helper/worker process")

        dependency_risk = "low"
        remediation_allowed = True
        if is_exempt_process:
            dependency_risk = "low"
            remediation_allowed = True
        else:
            is_resource_intense = cpu_percent >= 15.0 or memory_percent >= 15.0
            if child_count > 0 and is_resource_intense:
                dependency_risk = "high"
                remediation_allowed = False
            elif (helper_process or same_executable_count > 1) and is_resource_intense:
                dependency_risk = "medium"
                remediation_allowed = True

        summary = "No obvious dependency risks detected."
        if notes:
            summary = "Dependency-aware remediation caution: " + "; ".join(notes) + "."

        return {
            "dependency_risk": dependency_risk,
            "dependency_notes": notes,
            "dependency_summary": summary,
            "helper_process": helper_process,
            "remediation_allowed": remediation_allowed,
        }

    def _trust_profile(self, process: dict[str, Any]) -> dict[str, Any]:
        name = str(process.get("name") or "").lower()
        executable = str(process.get("executable") or "")
        normalized_executable = executable.lower().replace("/", "\\")
        cmdline = [str(part).lower() for part in process.get("cmdline") or []]
        indicators: list[str] = []

        name_risk = "normal"
        location_risk = "normal"
        trust_level = "unknown"

        if name in self.MASQUERADE_NAMES:
            indicators.append("process name looks like a disguised system executable")
            name_risk = "suspicious"

        if any(item.endswith(self.DOUBLE_EXTENSION_SUFFIXES) for item in [normalized_executable, *cmdline]):
            indicators.append("command line or executable uses a double-extension filename")
            name_risk = "suspicious"

        if normalized_executable and any(marker in normalized_executable for marker in self.SUSPICIOUS_PATH_MARKERS):
            indicators.append("executable is running from a suspicious or recycle bin path")
            location_risk = "suspicious"

        trusted_roots = self.WINDOWS_SYSTEM_ROOTS if os.name == "nt" else self.POSIX_TRUSTED_ROOTS
        normalized_roots = [root.lower().replace("/", "\\") for root in trusted_roots if root]

        if normalized_executable and any(normalized_executable.startswith(root) for root in normalized_roots):
            if os.name == "nt" and normalized_executable.startswith(os.environ.get("WINDIR", "C:\\Windows").lower()):
                trust_level = "system"
            else:
                trust_level = "known"
        elif normalized_executable:
            trust_level = "user"

        if name_risk == "suspicious" or location_risk == "suspicious":
            trust_level = "suspicious"

        # Safely evaluate resource metrics for threat level scoring
        try:
            raw_cpu = process.get("cpu_percent")
            cpu_val = float(raw_cpu) if raw_cpu is not None else 0.0
        except (ValueError, TypeError):
            cpu_val = 0.0

        try:
            raw_mem = process.get("memory_percent")
            mem_val = float(raw_mem) if raw_mem is not None else 0.0
        except (ValueError, TypeError):
            mem_val = 0.0

        status = str(process.get("status") or "unknown").lower()
        is_hung_or_dead = status in {"zombie", "dead"}
        child_count = int(process.get("child_count") or 0)

        threat_notes = list(indicators)
        abnormal_signals = 0

        # CPU usage indicators
        if cpu_val >= 70.0:
            threat_notes.append(f"serious abnormal CPU usage ({cpu_val}%)")
            abnormal_signals += 2
        elif cpu_val >= 15.0:
            threat_notes.append(f"moderate abnormal CPU usage ({cpu_val}%)")
            abnormal_signals += 1

        # Memory usage indicators
        if mem_val >= 50.0:
            threat_notes.append(f"serious abnormal memory usage ({mem_val}%)")
            abnormal_signals += 2
        elif mem_val >= 25.0:
            threat_notes.append(f"moderate abnormal memory usage ({mem_val}%)")
            abnormal_signals += 1

        # Identity & process state indicators
        if trust_level == "suspicious":
            abnormal_signals += 2
        elif indicators:
            abnormal_signals += 1

        if is_hung_or_dead:
            threat_notes.append(f"process in {status} state")
            abnormal_signals += 2

        if child_count >= 6 and not bool(process.get("helper_process")):
            threat_notes.append(f"excessive child processes ({child_count})")
            abnormal_signals += 1

        # Threat classification: Low, Medium, High, Critical
        if (
            (trust_level == "suspicious" and (cpu_val >= 15.0 or mem_val >= 15.0 or is_hung_or_dead))
            or (is_hung_or_dead and abnormal_signals >= 3)
            or abnormal_signals >= 3
        ):
            threat_risk = "critical"
        elif (
            cpu_val >= 70.0
            or mem_val >= 50.0
            or trust_level == "suspicious"
            or abnormal_signals >= 2
        ):
            threat_risk = "high"
        elif (
            cpu_val >= 15.0
            or mem_val >= 25.0
            or indicators
            or abnormal_signals >= 1
        ):
            threat_risk = "medium"
        else:
            threat_risk = "low"

        threat_summary = "No obvious trust issues detected."
        if threat_notes:
            threat_summary = "Threat indicators: " + "; ".join(threat_notes) + "."

        return {
            "trust_level": trust_level,
            "name_risk": name_risk,
            "location_risk": location_risk,
            "threat_risk": threat_risk,
            "threat_level": threat_risk.capitalize(),
            "suspicious_indicators": threat_notes,
            "trust_summary": threat_summary,
        }
