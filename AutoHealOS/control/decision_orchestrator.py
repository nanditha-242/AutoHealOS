from __future__ import annotations

from typing import Any


class DecisionOrchestrator:
    """Converts policies into concrete actions while tracking repeated offenders."""

    def __init__(self) -> None:
        self._strike_count: dict[str, int] = {}

    def decide(
        self,
        policies: list[dict[str, Any]],
        process_lookup: dict[int, dict[str, Any]],
    ) -> list[dict[str, Any]]:
        actions: list[dict[str, Any]] = []
        active_keys = {policy["entity_key"] for policy in policies}

        stale_keys = [key for key in self._strike_count if key not in active_keys]
        for key in stale_keys:
            del self._strike_count[key]

        for policy in policies:
            key = policy["entity_key"]
            self._strike_count[key] = self._strike_count.get(key, 0) + 1
            strikes = self._strike_count[key]
            action_type = policy["recommended_action"]
            entity_type = policy["entity_type"]
            entity_id = policy["entity_id"]

            if action_type == "alert":
                actions.append(self._build_action("send_alert", policy, strikes))
                continue

            if action_type == "cleanup_memory":
                actions.append(self._build_action("cleanup_memory", policy, strikes))
                actions.append(self._build_action("send_alert", policy, strikes))
                continue

            if entity_type != "process":
                actions.append(self._build_action("send_alert", policy, strikes))
                continue

            pid = int(entity_id)
            process_info = process_lookup.get(pid, {})

            if action_type == "throttle_process":
                if strikes >= 2:
                    actions.append(self._build_action("lower_priority", policy, strikes, process_info))
                if strikes >= 4:
                    actions.append(self._build_action("terminate_process", policy, strikes, process_info))
                else:
                    actions.append(self._build_action("send_alert", policy, strikes, process_info))
                continue

            if action_type == "terminate_process":
                if strikes >= 2:
                    actions.append(self._build_action("terminate_process", policy, strikes, process_info))
                else:
                    actions.append(self._build_action("send_alert", policy, strikes, process_info))
                continue

            if action_type == "restart_process":
                actions.append(self._build_action("restart_process", policy, strikes, process_info))
                actions.append(self._build_action("send_alert", policy, strikes, process_info))

        return actions

    def _build_action(
        self,
        action_type: str,
        policy: dict[str, Any],
        strikes: int,
        process_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        process_info = process_info or {}
        return {
            "timestamp": policy["timestamp"],
            "action_type": action_type,
            "entity_type": policy["entity_type"],
            "entity_id": policy["entity_id"],
            "severity": policy["severity"],
            "message": policy["message"],
            "policy_name": policy["policy_name"],
            "strikes": strikes,
            "process": process_info,
        }
