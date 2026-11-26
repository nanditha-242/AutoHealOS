import unittest
from types import SimpleNamespace
from unittest.mock import patch

from monitor.process_inspector import ProcessInspector
from monitor.system_monitor import SystemMonitor


class ProcessInspectorDependencyRiskTests(unittest.TestCase):
    def test_helper_process_without_children_is_not_high_risk(self) -> None:
        inspector = ProcessInspector()
        profile = inspector._dependency_profile(
            {
                "cmdline": ["/path/to/app", "--renderer"],
                "child_count": 0,
                "same_executable_count": 1,
            }
        )

        self.assertEqual(profile["dependency_risk"], "low")
        self.assertTrue(profile["remediation_allowed"])

    def test_moderate_process_with_children_is_not_high_risk(self) -> None:
        inspector = ProcessInspector()
        profile = inspector._dependency_profile(
            {
                "cmdline": ["/path/to/app"],
                "child_count": 2,
                "same_executable_count": 1,
                "cpu_percent": 12.0,
                "memory_percent": 12.0,
            }
        )

        self.assertEqual(profile["dependency_risk"], "low")
        self.assertTrue(profile["remediation_allowed"])

    def test_high_resource_process_with_children_is_high_risk(self) -> None:
        inspector = ProcessInspector()
        profile = inspector._dependency_profile(
            {
                "cmdline": ["/path/to/app"],
                "child_count": 2,
                "same_executable_count": 1,
                "cpu_percent": 22.0,
                "memory_percent": 12.0,
            }
        )

        self.assertEqual(profile["dependency_risk"], "high")
        self.assertFalse(profile["remediation_allowed"])

    def test_low_resource_process_with_children_is_not_high_risk(self) -> None:
        inspector = ProcessInspector()
        profile = inspector._dependency_profile(
            {
                "cmdline": ["/path/to/app"],
                "child_count": 2,
                "same_executable_count": 1,
                "cpu_percent": 1.5,
                "memory_percent": 1.5,
            }
        )

        self.assertEqual(profile["dependency_risk"], "low")
        self.assertTrue(profile["remediation_allowed"])

    def test_cpu_percent_is_normalized_by_logical_cpu_count(self) -> None:
        inspector = ProcessInspector()
        inspector._logical_cpu_count = 4
        cpu_times_before = SimpleNamespace(user=1.0, system=1.0)
        cpu_times_after = SimpleNamespace(user=2.0, system=2.0)

        first = inspector._cpu_percent((100, 1.0), cpu_times_before, 10.0)
        second = inspector._cpu_percent((100, 1.0), cpu_times_after, 11.0)

        self.assertEqual(first, 0.0)
        self.assertEqual(second, 50.0)

    def test_idle_process_is_not_trackable(self) -> None:
        inspector = ProcessInspector()

        self.assertFalse(
            inspector._is_trackable_process(
                {
                    "pid": 0,
                    "name": "System Idle Process",
                }
            )
        )


class ProcessInspectorRankingAndDataTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inspector = ProcessInspector()

    def test_ranking_includes_both_top_cpu_and_top_memory_consumers(self) -> None:
        mock_processes = [
            {"pid": 101, "name": "cpu_heavy_1", "cpu_percent": 90.0, "memory_mb": 50.0, "memory_percent": 1.0, "status": "running"},
            {"pid": 102, "name": "cpu_heavy_2", "cpu_percent": 80.0, "memory_mb": 60.0, "memory_percent": 1.2, "status": "running"},
            {"pid": 103, "name": "mem_heavy_1", "cpu_percent": 0.0, "memory_mb": 4000.0, "memory_percent": 45.0, "status": "running"},
            {"pid": 104, "name": "mem_heavy_2", "cpu_percent": 0.5, "memory_mb": 3500.0, "memory_percent": 40.0, "status": "running"},
            {"pid": 105, "name": "idle_1", "cpu_percent": 0.1, "memory_mb": 20.0, "memory_percent": 0.5, "status": "running"},
            {"pid": 106, "name": "idle_2", "cpu_percent": 0.2, "memory_mb": 30.0, "memory_percent": 0.6, "status": "running"},
        ]

        ranked = self.inspector.rank_top_processes(mock_processes, limit=4)
        ranked_pids = [p["pid"] for p in ranked]

        # Must have exactly 4 items without duplicates
        self.assertEqual(len(ranked), 4)
        self.assertEqual(len(set(ranked_pids)), 4)

        # Both the top CPU consumer and top memory consumer must be present in the top list
        self.assertIn(101, ranked_pids)
        self.assertIn(103, ranked_pids)
        # 2nd top CPU and 2nd top memory must also be present
        self.assertIn(102, ranked_pids)
        self.assertIn(104, ranked_pids)

    def test_high_memory_process_does_not_disappear_with_zero_cpu(self) -> None:
        mock_processes = [
            {"pid": 1, "name": "low_cpu_1", "cpu_percent": 1.0, "memory_mb": 10.0},
            {"pid": 2, "name": "low_cpu_2", "cpu_percent": 2.0, "memory_mb": 10.0},
            {"pid": 3, "name": "low_cpu_3", "cpu_percent": 3.0, "memory_mb": 10.0},
            {"pid": 4, "name": "huge_memory_zero_cpu", "cpu_percent": 0.0, "memory_mb": 8192.0},
        ]

        # Ranking with limit=2 must include the huge memory process despite 0% CPU
        ranked = self.inspector.rank_top_processes(mock_processes, limit=2)
        pids = [p["pid"] for p in ranked]

        self.assertIn(4, pids)
        self.assertEqual(ranked[0]["pid"], 3)  # Top CPU
        self.assertEqual(ranked[1]["pid"], 4)  # Top Memory

    def test_no_duplicate_pids_when_process_is_top_in_both(self) -> None:
        mock_processes = [
            {"pid": 10, "name": "beast", "cpu_percent": 95.0, "memory_mb": 6000.0},
            {"pid": 20, "name": "cpu_only", "cpu_percent": 85.0, "memory_mb": 100.0},
            {"pid": 30, "name": "mem_only", "cpu_percent": 0.0, "memory_mb": 5000.0},
            {"pid": 40, "name": "small", "cpu_percent": 1.0, "memory_mb": 50.0},
        ]

        ranked = self.inspector.rank_top_processes(mock_processes, limit=3)
        pids = [p["pid"] for p in ranked]

        self.assertEqual(len(pids), 3)
        self.assertEqual(len(set(pids)), 3)
        self.assertEqual(pids, [10, 30, 20])

    def test_limit_edge_cases(self) -> None:
        mock_processes = [
            {"pid": 1, "name": "p1", "cpu_percent": 10.0, "memory_mb": 100.0},
            {"pid": 2, "name": "p2", "cpu_percent": 20.0, "memory_mb": 200.0},
        ]

        self.assertEqual(len(self.inspector.rank_top_processes(mock_processes, limit=0)), 0)
        self.assertEqual(len(self.inspector.rank_top_processes(mock_processes, limit=None)), 2)
        self.assertEqual(len(self.inspector.rank_top_processes([], limit=10)), 0)

    def test_inspect_processes_live_fields(self) -> None:
        processes = self.inspector.inspect_processes(limit=5)
        if not processes:
            self.skipTest("No running processes accessible in test environment.")

        for process in processes:
            self.assertIn("pid", process)
            self.assertIsInstance(process["pid"], int)
            self.assertIn("name", process)
            self.assertIsInstance(process["name"], str)
            self.assertIn("cpu_percent", process)
            self.assertIsInstance(process["cpu_percent"], float)
            self.assertIn("memory_mb", process)
            self.assertIsInstance(process["memory_mb"], float)
            self.assertIn("rss_mb", process)
            self.assertIn("memory_percent", process)
            self.assertIsInstance(process["memory_percent"], float)
            self.assertIn("status", process)
            self.assertIsInstance(process["status"], str)
            self.assertIn("threat_risk", process)
            self.assertIn("dependency_risk", process)

    def test_new_process_initial_cpu_zero_and_subsequent_update(self) -> None:
        inspector = ProcessInspector()
        inspector._logical_cpu_count = 2

        key = (5555, 1000.0)
        times_1 = SimpleNamespace(user=1.0, system=0.5)
        times_2 = SimpleNamespace(user=2.0, system=1.5)

        # First observation of a new process must return 0.0 safely
        cpu_first = inspector._cpu_percent(key, times_1, 10.0)
        self.assertEqual(cpu_first, 0.0)
        self.assertIn(key, inspector._cpu_snapshots)
        self.assertEqual(inspector._cpu_snapshots[key], (1.5, 10.0))

        # Subsequent observation 2 seconds later with 2.0s additional CPU time across 2 cores:
        # (3.5 - 1.5) / 2.0 * 100 = 100% -> normalized by 2 cores = 50.0%
        cpu_second = inspector._cpu_percent(key, times_2, 12.0)
        self.assertEqual(cpu_second, 50.0)

    def test_process_cpu_snapshots_use_independent_timestamps(self) -> None:
        inspector = ProcessInspector()
        inspector._logical_cpu_count = 1

        key1 = (1001, 500.0)
        key2 = (1002, 500.0)

        # Process 1 measured at t=10.0s
        inspector._cpu_percent(key1, SimpleNamespace(user=1.0, system=0.0), 10.0)
        # Process 2 measured at t=12.5s (due to loop enumeration time)
        inspector._cpu_percent(key2, SimpleNamespace(user=2.0, system=0.0), 12.5)

        # Next cycle: Process 1 measured at t=15.0s (elapsed = 5.0s, delta cpu = 1.0s -> 20.0%)
        cpu1 = inspector._cpu_percent(key1, SimpleNamespace(user=2.0, system=0.0), 15.0)
        self.assertEqual(cpu1, 20.0)

        # Process 2 measured at t=16.5s (elapsed = 4.0s, delta cpu = 1.0s -> 25.0%)
        cpu2 = inspector._cpu_percent(key2, SimpleNamespace(user=3.0, system=0.0), 16.5)
        self.assertEqual(cpu2, 25.0)


class SystemMonitorAccuracyTests(unittest.TestCase):
    @patch("psutil.cpu_percent")
    def test_system_cpu_primed_in_init_and_single_sample_in_collect_metrics(self, mock_cpu) -> None:
        mock_cpu.return_value = 15.0

        monitor = SystemMonitor()
        # __init__ must call psutil.cpu_percent(interval=None) to prime the timer
        mock_cpu.assert_called_once_with(interval=None)

        mock_cpu.reset_mock()
        mock_cpu.return_value = 28.5

        metrics = monitor.collect_metrics(process_count=80)

        # collect_metrics must make exactly one call to psutil.cpu_percent(interval=None)
        mock_cpu.assert_called_once_with(interval=None)
        self.assertEqual(metrics["cpu_percent"], 28.5)
        self.assertIn("memory_percent", metrics)
        self.assertIn("memory_used_mb", metrics)
        self.assertIn("memory_available_mb", metrics)


if __name__ == "__main__":
    unittest.main()
