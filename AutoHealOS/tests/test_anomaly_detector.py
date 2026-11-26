import unittest

from analysis.anomaly_detector import AnomalyDetector
from monitor.process_inspector import ProcessInspector


class FakeProfiler:
    def build_profile(self):
        return {
            "cpu": {
                "current": 30.0,
                "average": 25.0,
                "max": 30.0,
                "stddev": 2.0,
                "spike_score": 0.0,
            }
        }

    def process_profile(self, pid: int):
        return {
            "cpu_average": 10.0,
            "cpu_stddev": 1.0,
            "memory_average": 5.0,
            "memory_stddev": 1.0,
            "samples": 4,
        }

    def process_spawn_profile(self, signature: str):
        if signature == "burst.exe":
            return {
                "starts_last_minute": 5,
                "starts_last_five_minutes": 5,
                "new_instances_in_cycle": 1,
            }
        return {
            "starts_last_minute": 1,
            "starts_last_five_minutes": 1,
            "new_instances_in_cycle": 0,
        }


class AnomalyDetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = AnomalyDetector()
        self.thresholds = {
            "cpu_warning": 85.0,
            "memory_critical": 90.0,
            "process_cpu_abnormal": 70.0,
            "process_memory_abnormal": 25.0,
            "cpu_spike_sigma": 2.0,
            "child_process_burst": 6.0,
            "process_restart_burst": 4.0,
            "network_connection_abnormal": 12.0,
            "multi_signal_min": 2.0,
        }
        self.system_metrics = {
            "timestamp": "2026-08-12T10:00:00+00:00",
            "cpu_percent": 20.0,
            "memory_percent": 40.0,
        }

    def test_suspicious_identity_and_network_trigger_multi_signal_alert(self) -> None:
        process = {
            "pid": 4242,
            "name": "svch0st.exe",
            "cpu_percent": 82.0,
            "memory_percent": 15.0,
            "status": "running",
            "cmdline": ["C:\\Users\\demo\\AppData\\Local\\Temp\\svch0st.exe"],
            "trust_level": "suspicious",
            "location_risk": "suspicious",
            "name_risk": "suspicious",
            "process_signature": "svch0st.exe",
            "child_count": 7,
            "same_executable_count": 1,
            "helper_process": False,
            "established_connection_count": 14,
            "remote_endpoint_count": 14,
        }

        anomalies = self.detector.detect(
            self.system_metrics,
            [process],
            self.thresholds,
            FakeProfiler(),
        )
        categories = {anomaly["category"] for anomaly in anomalies}

        self.assertIn("suspicious_process_identity", categories)
        self.assertIn("untrusted_process_high_cpu", categories)
        self.assertIn("unusual_network_activity", categories)
        self.assertIn("excessive_child_processes", categories)
        self.assertIn("multi_signal_process_risk", categories)

    def test_process_restart_burst_is_detected(self) -> None:
        process = {
            "pid": 5252,
            "name": "burst.exe",
            "cpu_percent": 10.0,
            "memory_percent": 5.0,
            "status": "running",
            "cmdline": ["C:\\Tools\\burst.exe"],
            "trust_level": "user",
            "location_risk": "normal",
            "name_risk": "normal",
            "process_signature": "burst.exe",
            "child_count": 0,
            "same_executable_count": 1,
            "helper_process": False,
            "established_connection_count": 0,
            "remote_endpoint_count": 0,
        }

        anomalies = self.detector.detect(
            self.system_metrics,
            [process],
            self.thresholds,
            FakeProfiler(),
        )
        categories = {anomaly["category"] for anomaly in anomalies}

        self.assertIn("process_restart_burst", categories)

    def test_helper_restart_burst_is_ignored_for_multi_process_apps(self) -> None:
        process = {
            "pid": 6000,
            "name": "ChatGPT.exe",
            "cpu_percent": 4.0,
            "memory_percent": 2.0,
            "status": "running",
            "cmdline": ["C:\\Program Files\\WindowsApps\\OpenAI.Codex\\ChatGPT.exe", "--renderer"],
            "trust_level": "known",
            "location_risk": "normal",
            "name_risk": "normal",
            "process_signature": "ChatGPT.exe",
            "child_count": 0,
            "same_executable_count": 7,
            "helper_process": True,
            "established_connection_count": 0,
            "remote_endpoint_count": 0,
        }

        anomalies = self.detector.detect(
            self.system_metrics,
            [process],
            self.thresholds,
            FakeProfiler(),
        )
        categories = {anomaly["category"] for anomaly in anomalies}

        self.assertNotIn("process_restart_burst", categories)
        self.assertNotIn("multi_signal_process_risk", categories)

    def test_normal_process_remains_low_threat_and_no_anomalies(self) -> None:
        process = {
            "pid": 1001,
            "name": "notepad.exe",
            "cpu_percent": 1.2,
            "memory_percent": 0.8,
            "memory_mb": 25.0,
            "status": "running",
            "cmdline": ["notepad.exe"],
            "trust_level": "known",
            "location_risk": "normal",
            "name_risk": "normal",
            "child_count": 0,
            "same_executable_count": 1,
            "helper_process": False,
        }

        anomalies = self.detector.detect(
            self.system_metrics,
            [process],
            self.thresholds,
            FakeProfiler(),
        )
        proc_anomalies = [a for a in anomalies if a.get("entity_type") == "process"]
        self.assertEqual(len(proc_anomalies), 0)

        inspector = ProcessInspector()
        profile = inspector._trust_profile(process)
        self.assertEqual(profile["threat_risk"], "low")
        self.assertEqual(profile["threat_level"], "Low")

    def test_high_cpu_detection_uses_numeric_values_and_sets_threat_levels(self) -> None:
        # Moderate CPU usage (30% with threshold 15%)
        thresholds = dict(self.thresholds, process_cpu_abnormal=15.0)
        proc_medium = {
            "pid": 2001,
            "name": "worker.exe",
            "cpu_percent": 30.0,
            "memory_percent": 5.0,
            "memory_mb": 120.0,
            "status": "running",
            "cmdline": ["worker.exe"],
            "trust_level": "known",
        }
        anomalies = self.detector.detect(
            self.system_metrics,
            [proc_medium],
            thresholds,
            FakeProfiler(),
        )
        cpu_anomalies = [a for a in anomalies if a["category"] == "process_cpu_abnormal"]
        self.assertEqual(len(cpu_anomalies), 1)
        self.assertEqual(cpu_anomalies[0]["threat_level"], "Medium")
        self.assertEqual(cpu_anomalies[0]["details"]["cpu_percent"], 30.0)
        self.assertEqual(cpu_anomalies[0]["details"]["memory_mb"], 120.0)
        self.assertIn("reason", cpu_anomalies[0]["details"])

        # Serious CPU usage (85% >= 70%)
        proc_high = {
            "pid": 2002,
            "name": "heavy.exe",
            "cpu_percent": 85.0,
            "memory_percent": 5.0,
            "memory_mb": 150.0,
            "status": "running",
            "cmdline": ["heavy.exe"],
            "trust_level": "known",
        }
        anomalies_high = self.detector.detect(
            self.system_metrics,
            [proc_high],
            thresholds,
            FakeProfiler(),
        )
        cpu_high_anomalies = [a for a in anomalies_high if a["category"] == "process_cpu_abnormal"]
        self.assertEqual(len(cpu_high_anomalies), 1)
        self.assertEqual(cpu_high_anomalies[0]["threat_level"], "High")

    def test_high_memory_uses_percent_not_mb_and_sets_threat_levels(self) -> None:
        # High MB (8000 MB) on large machine with low percentage (5%) must NOT trigger memory_percent threshold (25%)
        proc_large_mb_low_pct = {
            "pid": 3001,
            "name": "db.exe",
            "cpu_percent": 2.0,
            "memory_percent": 5.0,
            "memory_mb": 8000.0,
            "status": "running",
            "cmdline": ["db.exe"],
            "trust_level": "known",
        }
        anomalies = self.detector.detect(
            self.system_metrics,
            [proc_large_mb_low_pct],
            self.thresholds,
            FakeProfiler(),
        )
        mem_anomalies = [a for a in anomalies if a["category"] == "process_memory_abnormal"]
        self.assertEqual(len(mem_anomalies), 0)

        # High memory percent (35% >= 25% threshold) triggers process_memory_abnormal with threat level High
        proc_high_pct = {
            "pid": 3002,
            "name": "leak.exe",
            "cpu_percent": 2.0,
            "memory_percent": 35.0,
            "memory_mb": 1400.0,
            "status": "running",
            "cmdline": ["leak.exe"],
            "trust_level": "known",
        }
        anomalies_high = self.detector.detect(
            self.system_metrics,
            [proc_high_pct],
            self.thresholds,
            FakeProfiler(),
        )
        mem_high = [a for a in anomalies_high if a["category"] == "process_memory_abnormal"]
        self.assertEqual(len(mem_high), 1)
        self.assertEqual(mem_high[0]["threat_level"], "High")
        self.assertEqual(mem_high[0]["details"]["memory_percent"], 35.0)
        self.assertEqual(mem_high[0]["details"]["memory_mb"], 1400.0)

        # Severe memory percent (60% >= 50%) triggers Critical threat level
        proc_critical_pct = {
            "pid": 3003,
            "name": "extreme.exe",
            "cpu_percent": 2.0,
            "memory_percent": 60.0,
            "memory_mb": 4000.0,
            "status": "running",
            "cmdline": ["extreme.exe"],
            "trust_level": "known",
        }
        anomalies_crit = self.detector.detect(
            self.system_metrics,
            [proc_critical_pct],
            self.thresholds,
            FakeProfiler(),
        )
        mem_crit = [a for a in anomalies_crit if a["category"] == "process_memory_abnormal"]
        self.assertEqual(len(mem_crit), 1)
        self.assertEqual(mem_crit[0]["threat_level"], "Critical")

    def test_missing_and_invalid_metric_values_safety(self) -> None:
        malformed_processes = [
            {"pid": 4001, "name": "none_cpu", "cpu_percent": None, "memory_percent": None},
            {"pid": 4002, "name": "nan_cpu", "cpu_percent": float("nan"), "memory_percent": float("nan")},
            {"pid": 4003, "name": "str_cpu", "cpu_percent": "bad", "memory_percent": "bad"},
            {"pid": 4004},  # Missing name and all metrics
            {},  # Empty dictionary
        ]

        # Must not raise exceptions or crash
        anomalies = self.detector.detect(
            {"timestamp": "2026-08-12T10:00:00+00:00", "cpu_percent": None, "memory_percent": None},
            malformed_processes,
            self.thresholds,
            FakeProfiler(),
        )
        proc_anomalies = [a for a in anomalies if a.get("entity_type") == "process"]
        self.assertEqual(len(proc_anomalies), 0)

    def test_process_disappearance_safety(self) -> None:
        # Empty process list
        anomalies = self.detector.detect(
            self.system_metrics,
            [],
            self.thresholds,
            FakeProfiler(),
        )
        self.assertIsInstance(anomalies, list)

        # Process with invalid pid or missing
        anomalies2 = self.detector.detect(
            self.system_metrics,
            [{"pid": -1, "name": "ghost"}, {"pid": 0, "name": "zero"}],
            self.thresholds,
            FakeProfiler(),
        )
        self.assertIsInstance(anomalies2, list)

    def test_threat_level_assignment_in_process_inspector(self) -> None:
        inspector = ProcessInspector()

        # Normal -> Low
        p_normal = {"pid": 5001, "name": "app.exe", "cpu_percent": 1.0, "memory_percent": 2.0}
        self.assertEqual(inspector._trust_profile(p_normal)["threat_risk"], "low")
        self.assertEqual(inspector._trust_profile(p_normal)["threat_level"], "Low")

        # Moderate resource usage -> Medium
        p_medium = {"pid": 5002, "name": "busy.exe", "cpu_percent": 20.0, "memory_percent": 5.0}
        self.assertEqual(inspector._trust_profile(p_medium)["threat_risk"], "medium")
        self.assertEqual(inspector._trust_profile(p_medium)["threat_level"], "Medium")

        # Serious resource usage -> High
        p_high = {"pid": 5003, "name": "intense.exe", "cpu_percent": 80.0, "memory_percent": 5.0}
        self.assertEqual(inspector._trust_profile(p_high)["threat_risk"], "high")
        self.assertEqual(inspector._trust_profile(p_high)["threat_level"], "High")

        # Multiple abnormal indicators -> Critical
        p_critical = {
            "pid": 5004,
            "name": "svch0st.exe",
            "cpu_percent": 45.0,
            "memory_percent": 30.0,
        }
        self.assertEqual(inspector._trust_profile(p_critical)["threat_risk"], "critical")
        self.assertEqual(inspector._trust_profile(p_critical)["threat_level"], "Critical")

    def test_alert_creation_and_deduplication(self) -> None:
        import tempfile
        import time
        from pathlib import Path
        from unittest.mock import MagicMock
        from api.main import AutoHealService, SQLiteRepository

        service = AutoHealService(interval_seconds=2)
        test_db = Path(tempfile.gettempdir()) / f"test_dedup_{int(time.time()*1000)}.db"
        service.repository = SQLiteRepository(test_db)

        # Mock inspector to produce a high CPU process
        high_cpu_proc = {
            "pid": 9999,
            "name": "stress.exe",
            "cpu_percent": 85.0,
            "memory_percent": 10.0,
            "memory_mb": 200.0,
            "status": "running",
            "cmdline": ["stress.exe"],
            "trust_level": "known",
            "child_count": 0,
            "same_executable_count": 1,
            "helper_process": False,
            "established_connection_count": 0,
            "remote_endpoint_count": 0,
        }

        service.inspector.inspect_processes = MagicMock(return_value=[high_cpu_proc])
        service.monitor.collect_metrics = MagicMock(return_value={
            "timestamp": "2026-08-12T10:00:00+00:00",
            "cpu_percent": 20.0,
            "memory_percent": 30.0,
            "disk_percent": 40.0,
            "process_count": 1,
        })

        initial_alerts_len = len(service.alerts(limit=50))
        self.assertEqual(initial_alerts_len, 0)

        # Cycle 1: new anomaly should insert an alert
        service._monitor_cycle()
        alerts_after_c1 = service.alerts(limit=50)
        self.assertGreater(len(alerts_after_c1), initial_alerts_len)

        top_alert = alerts_after_c1[0]
        self.assertEqual(top_alert["category"], "process_cpu_abnormal")
        self.assertEqual(top_alert["threat_level"], "High")
        self.assertIn("reason", top_alert["details"])
        self.assertEqual(top_alert["details"]["pid"], 9999)
        self.assertEqual(top_alert["details"]["memory_mb"], 200.0)

        # Cycle 2: same process state must NOT duplicate the alert
        service.monitor.collect_metrics = MagicMock(return_value={
            "timestamp": "2026-08-12T10:00:02+00:00",
            "cpu_percent": 20.0,
            "memory_percent": 30.0,
            "disk_percent": 40.0,
            "process_count": 1,
        })
        service._monitor_cycle()
        alerts_after_c2 = service.alerts(limit=50)
        self.assertEqual(len(alerts_after_c2), len(alerts_after_c1))

    def test_legitimate_processes_in_user_dirs_not_flagged_as_suspicious(self) -> None:
        from monitor.process_inspector import ProcessInspector
        inspector = ProcessInspector()

        # Legitimate Python running in a downloaded virtualenv
        python_proc = {
            "name": "python.exe",
            "executable": "C:\\Users\\Admin\\Downloads\\autohealos _updated\\.venv\\Scripts\\python.exe",
            "cmdline": ["C:\\Users\\Admin\\Downloads\\autohealos _updated\\.venv\\Scripts\\python.exe", "main.py"],
            "cpu_percent": 1.5,
            "memory_percent": 0.8,
        }
        profile = inspector._trust_profile(python_proc)
        self.assertEqual(profile["location_risk"], "normal")
        self.assertEqual(profile["name_risk"], "normal")
        self.assertNotEqual(profile["trust_level"], "suspicious")
        self.assertEqual(profile["threat_risk"], "low")

        # Legitimate VS Code / Cursor worker in temp
        code_proc = {
            "name": "Code.exe",
            "executable": "C:\\Users\\Admin\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
            "cmdline": ["Code.exe"],
            "cpu_percent": 2.0,
            "memory_percent": 1.2,
        }
        code_profile = inspector._trust_profile(code_proc)
        self.assertEqual(code_profile["location_risk"], "normal")
        self.assertEqual(code_profile["name_risk"], "normal")
        self.assertNotEqual(code_profile["trust_level"], "suspicious")
        self.assertEqual(code_profile["threat_risk"], "low")

        # AnomalyDetector should not raise suspicious_process_identity
        anomalies = self.detector.detect(
            self.system_metrics,
            [python_proc, code_proc],
            self.thresholds,
            FakeProfiler(),
        )
        categories = [a["category"] for a in anomalies]
        self.assertNotIn("suspicious_process_identity", categories)

    def test_recycle_bin_process_is_flagged_as_suspicious(self) -> None:
        from monitor.process_inspector import ProcessInspector
        inspector = ProcessInspector()

        malware_proc = {
            "pid": 6666,
            "name": "updater.exe",
            "executable": "C:\\$Recycle.Bin\\S-1-5-21\\updater.exe",
            "cmdline": ["updater.exe"],
            "cpu_percent": 1.0,
            "memory_percent": 0.5,
        }
        profile = inspector._trust_profile(malware_proc)
        self.assertEqual(profile["location_risk"], "suspicious")
        self.assertEqual(profile["trust_level"], "suspicious")

        malware_proc.update(profile)
        malware_proc["status"] = "running"
        anomalies = self.detector.detect(
            self.system_metrics,
            [malware_proc],
            self.thresholds,
            FakeProfiler(),
        )
        categories = [a["category"] for a in anomalies]
        self.assertIn("suspicious_process_identity", categories)


if __name__ == "__main__":
    unittest.main()

