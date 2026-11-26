from __future__ import annotations

import gc
import logging
import os
import subprocess
from typing import Any

import psutil


class ActionExecutor:
    """Executes remediation plans with basic safety controls."""

    def __init__(self, logger: logging.Logger, actions_enabled: bool = True) -> None:
        self.logger = logger
        self.actions_enabled = actions_enabled
        self.current_pid = os.getpid()

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        action_type = action["action_type"]

        if action_type == "send_alert":
            return self._result(action, "success", "Alert dispatched to log stream.")

        if action_type == "cleanup_memory":
            gc.collect()
            return self._result(action, "success", "Triggered Python garbage collection.")

        if not self.actions_enabled:
            return self._result(action, "skipped", "Remediation actions are disabled by configuration.")

        if action_type == "lower_priority":
            return self._lower_priority(action)
        if action_type == "terminate_process":
            return self._terminate_process(action)
        if action_type == "restart_process":
            terminated = self._terminate_process(action)
            if terminated["status"] == "success":
                return self._restart_process(action)
            return terminated

        return self._result(action, "skipped", f"No executor is defined for action {action_type}.")

    def _lower_priority(self, action: dict[str, Any]) -> dict[str, Any]:
        process = self._load_process(action)
        if not process:
            return self._result(action, "skipped", "Target process is no longer available.")
        if self._is_protected(process):
            return self._result(action, "skipped", "Protected process; priority change skipped.")

        try:
            if os.name == "nt":
                process.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
            else:
                process.nice(min(process.nice() + 5, 19))
            return self._result(action, "success", f"Lowered priority for PID {process.pid}.")
        except (psutil.Error, PermissionError) as exc:
            return self._result(action, "failed", f"Priority change failed: {exc}")

    def _terminate_process(self, action: dict[str, Any]) -> dict[str, Any]:
        process = self._load_process(action)
        if not process:
            return self._result(action, "skipped", "Target process is no longer available.")
        if self._is_protected(process):
            return self._result(action, "skipped", "Protected process; termination skipped.")

        dependency_reason = self._dependency_block_reason(action, process)
        if dependency_reason:
            return self._result(action, "skipped", dependency_reason)

        try:
            process.terminate()
            process.wait(timeout=3)
            return self._result(action, "success", f"Terminated PID {process.pid}.")
        except psutil.TimeoutExpired:
            try:
                process.kill()
                process.wait(timeout=2)
                return self._result(action, "success", f"Force-killed PID {process.pid}.")
            except (psutil.Error, PermissionError) as exc:
                return self._result(action, "failed", f"Termination escalation failed: {exc}")
        except (psutil.Error, PermissionError) as exc:
            return self._result(action, "failed", f"Termination failed: {exc}")

    def _restart_process(self, action: dict[str, Any]) -> dict[str, Any]:
        process_info = action.get("process") or {}
        cmdline = process_info.get("cmdline") or []
        if not cmdline:
            return self._result(action, "skipped", "No restart command is available for the process.")

        try:
            subprocess.Popen(cmdline, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return self._result(action, "success", f"Restarted process with command: {' '.join(cmdline)}")
        except OSError as exc:
            return self._result(action, "failed", f"Restart failed: {exc}")

    def _load_process(self, action: dict[str, Any]) -> psutil.Process | None:
        try:
            return psutil.Process(int(action["entity_id"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, ValueError, TypeError):
            return None

    def _dependency_block_reason(self, action: dict[str, Any], process: psutil.Process) -> str | None:
        process_info = action.get("process") or {}
        dependency_risk = str(process_info.get("dependency_risk") or "low").lower()
        remediation_allowed = bool(process_info.get("remediation_allowed", True))

        if dependency_risk != "high" and remediation_allowed:
            return None

        reasons = [str(note) for note in process_info.get("dependency_notes") or [] if str(note).strip()]

        try:
            live_child_count = len(process.children(recursive=False))
        except (psutil.Error, PermissionError):
            live_child_count = 0

        snapshot_child_count = int(process_info.get("child_count") or 0)
        child_count = max(live_child_count, snapshot_child_count)
        if child_count > 0 and not any("child process" in note for note in reasons):
            reasons.append(f"owns {child_count} child process(es)")

        same_executable_count = int(process_info.get("same_executable_count") or 1)
        if same_executable_count > 1 and not any("shares executable" in note for note in reasons):
            reasons.append(f"shares executable with {same_executable_count - 1} sibling process(es)")

        if not reasons:
            return None

        return "Dependency-aware safety check blocked termination/restart: " + "; ".join(reasons) + "."

    def _is_protected(self, process: psutil.Process) -> bool:
        try:
            username = (process.username() or "").lower()
            name = (process.name() or "").lower()
        except (psutil.Error, PermissionError):
            return True

        protected_users = {"system", "localservice", "networkservice", "root"}
        protected_names = {"system", "system idle process", "registry"}

        return process.pid in {0, 1, 2, 3, 4, self.current_pid} or username in protected_users or name in protected_names

    def _result(self, action: dict[str, Any], status: str, detail: str) -> dict[str, Any]:
        level = logging.INFO if status == "success" else logging.WARNING if status == "skipped" else logging.ERROR
        self.logger.log(
            level,
            "action=%s status=%s entity=%s detail=%s",
            action["action_type"],
            status,
            action["entity_id"],
            detail,
        )
        return {
            "timestamp": action["timestamp"],
            "action_type": action["action_type"],
            "entity_type": action["entity_type"],
            "entity_id": action["entity_id"],
            "status": status,
            "detail": detail,
            "severity": action["severity"],
            "policy_name": action["policy_name"],
        }
