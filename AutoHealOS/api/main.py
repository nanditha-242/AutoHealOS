from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from analysis.anomaly_detector import AnomalyDetector
from analysis.resource_profiler import ResourceProfiler
from control.action_executor import ActionExecutor
from control.decision_orchestrator import DecisionOrchestrator
from monitor.process_inspector import ProcessInspector
from monitor.system_monitor import SystemMonitor
from policy.policy_engine import PolicyEngine
from policy.threshold_manager import ThresholdManager


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_ROOT / "logs" / "system_logs.txt"
DB_FILE = PROJECT_ROOT / "logs" / "autohealos.db"
DASHBOARD_DIR = PROJECT_ROOT / "dashboard"


def configure_logger() -> logging.Logger:
    logger = logging.getLogger("autohealos")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.propagate = False
    return logger


LOGGER = configure_logger()


class MetricPayload(BaseModel):
    timestamp: str
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disk_percent: float = Field(ge=0, le=100)
    process_count: int = Field(ge=0)
    anomaly_count: int = Field(default=0, ge=0)
    action_count: int = Field(default=0, ge=0)


class AlertPayload(BaseModel):
    timestamp: str
    severity: str
    category: str
    message: str
    source: str = "external"
    details: dict[str, Any] = Field(default_factory=dict)
    threat_level: str | None = None


class SQLiteRepository:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.mode = "memory"
        self._metric_buffer: deque[dict[str, Any]] = deque(maxlen=500)
        self._alert_buffer: deque[dict[str, Any]] = deque(maxlen=500)
        self._setup()

    from contextlib import contextmanager

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _setup(self) -> None:
        candidates = [
            self.db_path,
            Path(tempfile.gettempdir()) / "autohealos.db",
        ]

        for candidate in candidates:
            try:
                candidate.parent.mkdir(parents=True, exist_ok=True)
                self.db_path = candidate
                with self._connect() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS metrics (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            cpu_percent REAL NOT NULL,
                            memory_percent REAL NOT NULL,
                            disk_percent REAL NOT NULL,
                            process_count INTEGER NOT NULL,
                            anomaly_count INTEGER NOT NULL,
                            action_count INTEGER NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS alerts (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            category TEXT NOT NULL,
                            message TEXT NOT NULL,
                            source TEXT NOT NULL,
                            details_json TEXT NOT NULL
                        )
                        """
                    )
                    conn.commit()
                self.mode = "sqlite"
                if candidate != candidates[0]:
                    LOGGER.warning("SQLite fallback enabled at %s after primary database initialization failed.", candidate)
                return
            except sqlite3.Error as exc:
                LOGGER.warning("SQLite initialization failed at %s: %s", candidate, exc)

        LOGGER.warning("SQLite unavailable; using in-memory history buffers.")

    def insert_metric(self, payload: MetricPayload) -> None:
        if self.mode != "sqlite":
            self._metric_buffer.append(payload.model_dump())
            return

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO metrics (
                    timestamp, cpu_percent, memory_percent, disk_percent,
                    process_count, anomaly_count, action_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.timestamp,
                    payload.cpu_percent,
                    payload.memory_percent,
                    payload.disk_percent,
                    payload.process_count,
                    payload.anomaly_count,
                    payload.action_count,
                ),
            )
            conn.commit()

    def insert_alert(self, payload: AlertPayload) -> None:
        details = dict(payload.details)
        if payload.threat_level and "threat_level" not in details:
            details["threat_level"] = payload.threat_level

        if self.mode != "sqlite":
            record = payload.model_dump()
            record["details"] = details
            if payload.threat_level:
                record["threat_level"] = payload.threat_level
            self._alert_buffer.append(record)
            return

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alerts (timestamp, severity, category, message, source, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.timestamp,
                    payload.severity,
                    payload.category,
                    payload.message,
                    payload.source,
                    json.dumps(details),
                ),
            )
            conn.commit()

    def get_metric_history(self, limit: int = 60) -> list[dict[str, Any]]:
        if self.mode != "sqlite":
            return list(self._metric_buffer)[-limit:]

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, cpu_percent, memory_percent, disk_percent,
                       process_count, anomaly_count, action_count
                FROM metrics
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [dict(row) for row in reversed(rows)]

    def get_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        if self.mode != "sqlite":
            alerts = []
            for item in reversed(list(self._alert_buffer)[-limit:]):
                rec = dict(item)
                if "threat_level" not in rec and "details" in rec and "threat_level" in rec["details"]:
                    rec["threat_level"] = rec["details"]["threat_level"]
                alerts.append(rec)
            return alerts

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, severity, category, message, source, details_json
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        alerts = []
        for row in rows:
            record = dict(row)
            details = json.loads(record.pop("details_json"))
            record["details"] = details
            if "threat_level" in details:
                record["threat_level"] = details["threat_level"]
            alerts.append(record)
        return alerts


class AutoHealService:
    def __init__(self, interval_seconds: int = 2) -> None:
        self.interval_seconds = interval_seconds
        self.monitor = SystemMonitor()
        self.inspector = ProcessInspector()
        self.profiler = ResourceProfiler()
        self.threshold_manager = ThresholdManager()
        self.detector = AnomalyDetector()
        self.policy_engine = PolicyEngine()
        self.orchestrator = DecisionOrchestrator()
        self.executor = ActionExecutor(
            logger=LOGGER,
            actions_enabled=os.getenv("AUTOHEAL_ACTIONS_ENABLED", "false").lower() == "true",
        )
        self.repository = SQLiteRepository(DB_FILE)
        self._active_alert_keys: dict[str, str] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._current_state: dict[str, Any] = {
            "status": "starting",
            "timestamp": None,
            "system": {},
            "processes": [],
            "anomalies": [],
            "actions": [],
            "profile": {},
            "thresholds": {},
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="autohealos-monitor", daemon=True)
        self._thread.start()
        LOGGER.info("AutoHealOS monitoring service started.")

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)
        LOGGER.info("AutoHealOS monitoring service stopped.")

    def current_state(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._current_state))

    def history(self, limit: int = 60) -> list[dict[str, Any]]:
        return self.repository.get_metric_history(limit=limit)

    def alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.repository.get_alerts(limit=limit)

    def ingest_metric(self, payload: MetricPayload) -> None:
        self.repository.insert_metric(payload)

    def ingest_alert(self, payload: AlertPayload) -> None:
        self.repository.insert_alert(payload)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            cycle_start = time.monotonic()
            try:
                self._monitor_cycle()
            except Exception as exc:  # pragma: no cover
                LOGGER.exception("Monitoring cycle failed: %s", exc)
            elapsed = time.monotonic() - cycle_start
            wait_time = max(0.0, self.interval_seconds - elapsed)
            if wait_time > 0:
                self._stop_event.wait(wait_time)
            elif not self._stop_event.is_set():
                self._stop_event.wait(0.05)

    def _monitor_cycle(self) -> None:
        inspection_start = time.monotonic()
        processes = self.inspector.inspect_processes()
        inspection_duration = round(time.monotonic() - inspection_start, 3)
        process_lookup = {int(process["pid"]): process for process in processes}
        system_metrics = self.monitor.collect_metrics(process_count=len(processes))
        self.profiler.record(system_metrics, processes)

        profile = self.profiler.build_profile()
        thresholds = self.threshold_manager.current_thresholds(profile)
        anomalies = self.detector.detect(system_metrics, processes, thresholds, self.profiler)
        policies = self.policy_engine.evaluate(system_metrics, anomalies, thresholds)
        actions = self.orchestrator.decide(policies, process_lookup)
        executed_actions = [self.executor.execute(action) for action in actions]

        LOGGER.info(
            "metrics cpu=%s memory=%s disk=%s processes=%s anomalies=%s actions=%s inspection_duration=%.3fs",
            system_metrics["cpu_percent"],
            system_metrics["memory_percent"],
            system_metrics["disk_percent"],
            system_metrics["process_count"],
            len(anomalies),
            len(executed_actions),
            inspection_duration,
        )

        self.repository.insert_metric(
            MetricPayload(
                timestamp=system_metrics["timestamp"],
                cpu_percent=system_metrics["cpu_percent"],
                memory_percent=system_metrics["memory_percent"],
                disk_percent=system_metrics["disk_percent"],
                process_count=system_metrics["process_count"],
                anomaly_count=len(anomalies),
                action_count=len(executed_actions),
            )
        )

        current_anomaly_keys: set[str] = set()
        for anomaly in anomalies:
            entity_type = anomaly.get("entity_type", "unknown")
            entity_id = str(anomaly.get("entity_id", "unknown"))
            category = anomaly.get("category", "unknown")
            entity_key = f"{entity_type}:{entity_id}:{category}"
            current_anomaly_keys.add(entity_key)

            threat_sig = f"{anomaly.get('severity')}:{anomaly.get('threat_level')}"

            # Alert deduplication: only create a new alert when newly detected or when threat/severity changes
            if entity_key not in self._active_alert_keys or self._active_alert_keys[entity_key] != threat_sig:
                self._active_alert_keys[entity_key] = threat_sig
                self.repository.insert_alert(
                    AlertPayload(
                        timestamp=anomaly["timestamp"],
                        severity=anomaly["severity"],
                        category=anomaly["category"],
                        message=anomaly["message"],
                        source="anomaly",
                        details=anomaly.get("details", {}),
                        threat_level=anomaly.get("threat_level"),
                    )
                )

        # Clear resolved anomalies from active tracking so future occurrences generate alerts
        stale_alert_keys = [k for k in self._active_alert_keys if k not in current_anomaly_keys]
        for k in stale_alert_keys:
            del self._active_alert_keys[k]

        for action in executed_actions:
            if action.get("action_type") == "send_alert":
                continue
            if action.get("status") != "skipped":
                self.repository.insert_alert(
                    AlertPayload(
                        timestamp=action["timestamp"],
                        severity=action["severity"],
                        category=action["action_type"],
                        message=action["detail"],
                        source="action",
                        details=action,
                    )
                )

        with self._lock:
            self._current_state = {
                "status": "running",
                "timestamp": system_metrics["timestamp"],
                "system": system_metrics,
                "processes": processes,
                "anomalies": anomalies,
                "actions": executed_actions,
                "profile": profile,
                "thresholds": thresholds,
            }


service = AutoHealService(interval_seconds=2)


@asynccontextmanager
async def lifespan(_: FastAPI):
    service.start()
    yield
    service.stop()


app = FastAPI(
    title="AutoHealOS",
    description="Policy-driven autonomous OS framework for intelligent process and resource management.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR)), name="dashboard")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(DASHBOARD_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, Any]:
    state = service.current_state()
    return {
        "status": state["status"],
        "timestamp": state["timestamp"],
        "monitor_interval_seconds": service.interval_seconds,
    }


@app.get("/metrics/current")
def current_metrics() -> dict[str, Any]:
    state = service.current_state()
    if not state["timestamp"]:
        raise HTTPException(status_code=503, detail="Metrics are not available yet.")
    return state


@app.get("/metrics/history")
def metric_history(limit: int = 60) -> dict[str, Any]:
    safe_limit = min(max(limit, 1), 300)
    return {"items": service.history(limit=safe_limit)}


@app.post("/metrics")
def ingest_metrics(payload: MetricPayload) -> dict[str, str]:
    service.ingest_metric(payload)
    return {"status": "accepted"}


@app.get("/processes")
def processes() -> dict[str, Any]:
    state = service.current_state()
    return {"items": state["processes"]}


@app.get("/alerts")
def alerts(limit: int = 50) -> dict[str, Any]:
    safe_limit = min(max(limit, 1), 200)
    return {"items": service.alerts(limit=safe_limit)}


@app.post("/alerts")
def ingest_alert(payload: AlertPayload) -> dict[str, str]:
    service.ingest_alert(payload)
    return {"status": "accepted"}
