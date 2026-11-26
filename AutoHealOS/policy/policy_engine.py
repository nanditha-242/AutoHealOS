from __future__ import annotations

from typing import Any


class PolicyEngine:
    """Maps detected anomalies to policy outcomes and desired remediation."""

    def evaluate(
        self,
        system_metrics: dict[str, Any],
        anomalies: list[dict[str, Any]],
        thresholds: dict[str, float],
    ) -> list[dict[str, Any]]:
        policies: list[dict[str, Any]] = []

        for anomaly in anomalies:
            category = anomaly["category"]
            severity = anomaly["severity"]
            details = anomaly.get("details", {})
            entity_key = f"{anomaly['entity_type']}:{anomaly['entity_id']}:{category}"

            recommended_action = "alert"
            if category == "system_memory_critical":
                recommended_action = "cleanup_memory"
            elif category == "process_cpu_abnormal":
                recommended_action = "throttle_process"
            elif category == "process_memory_abnormal":
                recommended_action = "terminate_process"
            elif category == "hung_process":
                recommended_action = "restart_process"
            elif category == "untrusted_process_high_cpu":
                recommended_action = "throttle_process"
            elif category == "untrusted_process_high_memory":
                recommended_action = "terminate_process"

            policies.append(
                {
                    "timestamp": system_metrics["timestamp"],
                    "policy_name": f"policy_{category}",
                    "entity_key": entity_key,
                    "entity_type": anomaly["entity_type"],
                    "entity_id": anomaly["entity_id"],
                    "severity": severity,
                    "recommended_action": recommended_action,
                    "message": anomaly["message"],
                    "details": details,
                    "thresholds": thresholds,
                }
            )

        return policies
