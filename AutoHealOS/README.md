# AutoHealOS

AutoHealOS is a policy-driven autonomous operating system monitoring framework built with Python, `psutil`, FastAPI, SQLite, and a live web dashboard.

## Features

- Collects CPU, memory, disk, and process metrics every 2 seconds
- Profiles rolling resource history and detects spikes
- Evaluates rule-based policies for abnormal system and process behavior
- Executes corrective actions such as alerts, priority reduction, process termination, restart attempts, and memory cleanup
- Adds dependency-aware remediation safeguards before terminate/restart actions
- Stores metric and alert history in SQLite
- Exposes REST APIs for current metrics, history, processes, health, alerts, and external ingestion
- Serves a browser dashboard with live charts and anomaly visibility
- Uses inline SVG fallback charts when Chart.js is unavailable

## Project Structure

```text
AutoHealOS/
|-- monitor/
|-- analysis/
|-- policy/
|-- control/
|-- api/
|-- dashboard/
|-- logs/
|-- tests/
|-- requirements.txt
`-- README.md
```

## Local Setup

1. Open a terminal in the project root:

   ```powershell
   cd C:\Users\rskar\OneDrive\Desktop\autohealos\AutoHealOS
   ```

2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

4. Start the FastAPI application:

   ```powershell
   
   ```

   AutoHealOS starts in monitor-only mode by default. To opt into live remediation after reviewing the policies:

   ```powershell
   $env:AUTOHEAL_ACTIONS_ENABLED="true"
   uvicorn api.main:app --reload
   ```

5. Open the dashboard:

   [http://127.0.0.1:8000](http://127.0.0.1:8000)

## API Endpoints

- `GET /health`
- `GET /metrics/current`
- `GET /metrics/history?limit=30`
- `POST /metrics`
- `GET /processes`
- `GET /alerts?limit=20`
- `POST /alerts`

## Notes

- Logs are written to `logs/system_logs.txt`.
- SQLite state is stored in `logs/autohealos.db`.
- If the workspace blocks SQLite writes, AutoHealOS automatically falls back to a temp-file database and then to in-memory history buffers.
- Remediation includes process control operations. Run with appropriate permissions if you want the framework to lower priority, terminate, or restart processes.
- `AUTOHEAL_ACTIONS_ENABLED` defaults to `false` so monitoring starts in a safe observe-only mode.
- Set `AUTOHEAL_ACTIONS_ENABLED=true` only when you want AutoHealOS to lower priority, terminate, or restart processes.
- Terminate/restart actions perform dependency-aware safety checks and skip helper, parent, or multi-process application members.
- The first one or two cycles may show low process CPU values because `psutil` computes them across intervals.
- The process table excludes the Windows idle pseudo-process so alerts focus on real workloads.
uvicorn api.main:app --reload