function createSvgFallbackChart(canvas, label, borderColor, backgroundColor, max = 100) {
    const host = document.createElement("div");
    host.className = "fallback-chart";
    host.style.width = "100%";
    host.style.height = "300px";
    canvas.replaceWith(host);

    const chart = {
        host,
        max,
        data: {
            labels: [],
            datasets: [
                {
                    label,
                    data: [],
                    borderColor,
                    backgroundColor,
                },
            ],
        },
        update() {
            const bounds = host.getBoundingClientRect();
            const width = Math.max(Math.floor(bounds.width), 320);
            const height = Math.max(Math.floor(bounds.height), 220);

            const padding = { top: 20, right: 18, bottom: 28, left: 42 };
            const plotWidth = width - padding.left - padding.right;
            const plotHeight = height - padding.top - padding.bottom;
            const values = this.data.datasets[0].data;
            const gridLines = [];
            const axisLabels = [];

            for (let i = 0; i <= 5; i += 1) {
                const y = padding.top + (plotHeight / 5) * i;
                const value = Math.round(max - (max / 5) * i);
                gridLines.push(
                    `<line x1="${padding.left}" y1="${y}" x2="${width - padding.right}" y2="${y}" stroke="rgba(255,255,255,0.08)" stroke-width="1" />`
                );
                axisLabels.push(
                    `<text x="8" y="${y + 4}" fill="#93aab8" font-size="12" font-family="sans-serif">${value}</text>`
                );
            }

            if (!values.length) {
                host.innerHTML = `
                    <svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" preserveAspectRatio="none">
                        ${gridLines.join("")}
                        ${axisLabels.join("")}
                        <text x="${padding.left}" y="${padding.top + 18}" fill="rgba(147,170,184,0.7)" font-size="12" font-family="sans-serif">
                            Collecting live data...
                        </text>
                    </svg>
                `;
                return;
            }

            const points = values.map((value, index) => {
                const x = padding.left + (plotWidth * index) / Math.max(values.length - 1, 1);
                const normalized = Math.max(0, Math.min(max, Number(value) || 0)) / max;
                const y = padding.top + plotHeight - normalized * plotHeight;
                return { x, y };
            });

            const lastPoint = points[points.length - 1];
            const areaPath = [
                `M ${points[0].x} ${padding.top + plotHeight}`,
                ...points.map((point) => `L ${point.x} ${point.y}`),
                `L ${points[points.length - 1].x} ${padding.top + plotHeight}`,
                "Z",
            ].join(" ");
            const linePath = points
                .map((point, index) => `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`)
                .join(" ");

            const timeLabels = [];
            const labels = this.data.labels;
            if (labels && labels.length > 0) {
                timeLabels.push(
                    `<text x="${padding.left}" y="${height - 8}" fill="#93aab8" font-size="11" font-family="sans-serif">${labels[0]}</text>`
                );
                if (labels.length > 1) {
                    timeLabels.push(
                        `<text x="${width - padding.right}" y="${height - 8}" fill="#93aab8" font-size="11" font-family="sans-serif" text-anchor="end">${labels[labels.length - 1]}</text>`
                    );
                }
            }

            host.innerHTML = `
                <svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" preserveAspectRatio="none">
                    ${gridLines.join("")}
                    ${axisLabels.join("")}
                    ${timeLabels.join("")}
                    <path d="${areaPath}" fill="${backgroundColor}" />
                    <path d="${linePath}" fill="none" stroke="${borderColor}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" />
                    <circle cx="${lastPoint.x}" cy="${lastPoint.y}" r="3.5" fill="${borderColor}" />
                    <text x="${width - 110}" y="24" fill="#edf5f8" font-size="12" font-family="sans-serif">${label}</text>
                </svg>
            `;
        },
    };
    chart.update();
    return chart;
}

function createLineChart(canvasId, label, borderColor, backgroundColor) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) {
        return null;
    }

    if (typeof window.Chart === "undefined") {
        return createSvgFallbackChart(canvas, label, borderColor, backgroundColor);
    }

    return new Chart(canvas, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label,
                    data: [],
                    borderColor,
                    backgroundColor,
                    fill: true,
                    tension: 0.28,
                },
            ],
        },
        options: buildChartOptions(100),
    });
}

const cpuChart = createLineChart("cpuChart", "CPU %", "#56d1c2", "rgba(86, 209, 194, 0.18)");
const memoryChart = createLineChart("memoryChart", "Memory %", "#f3b35d", "rgba(243, 179, 93, 0.18)");
const activeCharts = [cpuChart, memoryChart].filter(Boolean);

const NOTIFIABLE_CATEGORIES = new Set([
    "process_cpu_abnormal",
    "process_memory_abnormal",
    "system_cpu_high",
    "system_memory_critical",
    "cpu_spike",
    "suspicious_process_identity",
    "untrusted_process_high_cpu",
    "untrusted_process_high_memory",
    "unusual_network_activity",
    "process_restart_burst",
    "excessive_child_processes",
    "multi_signal_process_risk",
    "critical_service_missing",
]);

const activeNotificationState = new Map();
const THREAT_RANKS = { low: 1, medium: 2, high: 3, critical: 4 };
const notificationButton = document.getElementById("notify-toggle");

function buildChartOptions(max) {
    return {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: {
                    color: "#edf5f8",
                },
            },
        },
        scales: {
            x: {
                ticks: { color: "#93aab8" },
                grid: { color: "rgba(255,255,255,0.05)" },
            },
            y: {
                min: 0,
                max,
                ticks: { color: "#93aab8" },
                grid: { color: "rgba(255,255,255,0.05)" },
            },
        },
    };
}

function shortTime(isoString) {
    if (!isoString) {
        return "--";
    }
    const date = new Date(isoString);
    return date.toLocaleTimeString();
}

function setText(id, value) {
    document.getElementById(id).textContent = value;
}

function setServiceStatus(status) {
    const node = document.getElementById("service-status");
    const normalized = (status || "unknown").toLowerCase();
    node.textContent = normalized.toUpperCase();
    node.className = "status-pill";

    if (normalized === "running") {
        node.classList.add("status-running");
        return;
    }

    if (normalized === "starting") {
        node.classList.add("status-starting");
        return;
    }

    node.classList.add("status-unavailable");
}

function formatLabel(value) {
    return String(value || "")
        .split("_")
        .filter(Boolean)
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(" ");
}

function updateNotificationButton() {
    if (!notificationButton) {
        return;
    }

    if (!("Notification" in window)) {
        notificationButton.textContent = "Notifications Unsupported";
        notificationButton.disabled = true;
        notificationButton.classList.add("is-disabled");
        return;
    }

    notificationButton.disabled = false;
    notificationButton.classList.remove("is-disabled");

    if (Notification.permission === "granted") {
        notificationButton.textContent = "Notifications Enabled";
        return;
    }

    if (Notification.permission === "denied") {
        notificationButton.textContent = "Notifications Blocked";
        return;
    }

    notificationButton.textContent = "Enable Notifications";
}

async function requestNotificationPermission() {
    if (!("Notification" in window) || Notification.permission !== "default") {
        updateNotificationButton();
        return;
    }

    try {
        await Notification.requestPermission();
    } catch (error) {
        console.error(error);
    }

    updateNotificationButton();
}

function isThreatEscalated(oldLevel, newLevel) {
    const oldRank = THREAT_RANKS[String(oldLevel || "low").toLowerCase()] || 1;
    const newRank = THREAT_RANKS[String(newLevel || "low").toLowerCase()] || 1;
    return newRank > oldRank;
}

function anomalyEntityKey(anomaly) {
    const details = anomaly.details || {};
    const pid = details.pid || anomaly.entity_id || anomaly.entityId || "system";
    return `${anomaly.category}:${pid}`;
}

function describeAnomaly(anomaly) {
    const details = anomaly.details || {};
    const name = details.name || "Process";
    const pid = details.pid ? ` (PID ${details.pid})` : "";

    if (anomaly.category === "process_cpu_abnormal") {
        return `${name}${pid} is using ${Number(details.cpu_percent || 0).toFixed(2)}% CPU.`;
    }

    if (anomaly.category === "process_memory_abnormal" || anomaly.category === "process_memory_mb_abnormal") {
        const memMb = typeof details.memory_mb === "number" ? `${details.memory_mb.toFixed(2)} MB` : `${Number(details.memory_percent || 0).toFixed(2)}%`;
        return `${name}${pid} is using ${memMb} memory.`;
    }

    return anomaly.reason || anomaly.message;
}

function notifyAnomalies(anomalies) {
    const currentKeys = new Set();

    anomalies
        .filter((anomaly) => NOTIFIABLE_CATEGORIES.has(anomaly.category))
        .forEach((anomaly) => {
            const key = anomalyEntityKey(anomaly);
            currentKeys.add(key);

            const details = anomaly.details || {};
            const threatLevel = anomaly.threat_level || details.threat_level || "Medium";
            const previousLevel = activeNotificationState.get(key);

            if (!previousLevel || isThreatEscalated(previousLevel, threatLevel)) {
                activeNotificationState.set(key, threatLevel);

                if ("Notification" in window && Notification.permission === "granted") {
                    const body = describeAnomaly(anomaly);
                    new Notification(`AutoHealOS: ${formatLabel(anomaly.category)}`, {
                        body,
                        tag: key,
                    });
                }
            }
        });

    for (const key of activeNotificationState.keys()) {
        if (!currentKeys.has(key)) {
            activeNotificationState.delete(key);
        }
    }
}

async function fetchJson(url) {
    const response = await fetch(url);
    if (!response.ok) {
        throw new Error(`Request failed: ${url}`);
    }
    return response.json();
}

function updateCharts(historyItems) {
    if (!cpuChart || !memoryChart) {
        return;
    }

    const items = Array.isArray(historyItems)
        ? historyItems
        : (historyItems && Array.isArray(historyItems.items) ? historyItems.items : []);
    const labels = items.map((item) => shortTime(item.timestamp));
    cpuChart.data.labels = labels;
    cpuChart.data.datasets[0].data = items.map((item) => Number(item.cpu_percent) || 0);
    cpuChart.update();

    memoryChart.data.labels = labels;
    memoryChart.data.datasets[0].data = items.map((item) => Number(item.memory_percent) || 0);
    memoryChart.update();
}

function renderProcesses(processes) {
    const tbody = document.getElementById("process-table");
    tbody.innerHTML = "";

    processes.slice(0, 10).forEach((process) => {
        const row = document.createElement("tr");
        const cpuClass = process.cpu_percent >= 70 ? "metric-hot" : "";
        const memoryClass = process.memory_percent >= 25 ? "metric-warm" : "";
        const riskLabel = process.threat_risk || process.dependency_risk || "low";
        const riskClass = `risk-${riskLabel}`;
        const riskSummary = process.trust_summary || process.dependency_summary || "No obvious risk indicators.";

        let memoryMb = process.memory_mb;
        if (typeof memoryMb !== "number" || isNaN(memoryMb)) {
            memoryMb = typeof process.rss_mb === "number" && !isNaN(process.rss_mb) ? process.rss_mb : 0;
        }
        const memoryText = `${Number(memoryMb).toFixed(2)} MB`;

        row.innerHTML = `
            <td>${process.pid}</td>
            <td>${process.name}</td>
            <td class="${cpuClass}">${process.cpu_percent.toFixed(2)}</td>
            <td class="${memoryClass}">${memoryText}</td>
            <td><span class="table-badge ${riskClass}" title="${riskSummary}">${formatLabel(riskLabel)}</span></td>
            <td><span class="table-badge">${process.status}</span></td>
        `;
        tbody.appendChild(row);
    });

    if (!tbody.children.length) {
        const row = document.createElement("tr");
        row.innerHTML = `<td colspan="6">No process data available yet.</td>`;
        tbody.appendChild(row);
    }
}

function renderAlerts(alerts) {
    const container = document.getElementById("alerts-list");
    container.innerHTML = "";

    alerts.slice(0, 15).forEach((alert) => {
        const card = document.createElement("article");
        const severity = (alert.severity || "warning").toLowerCase();
        const details = alert.details || {};
        const threatLevel = alert.threat_level || details.threat_level || (severity === "critical" ? "High" : "Medium");
        const threatRisk = threatLevel.toLowerCase();

        card.className = `alert-item ${severity}`;

        let targetInfo = "";
        if (details.pid || details.name) {
            const name = details.name || "Process";
            const pid = details.pid ? ` (PID: ${details.pid})` : "";
            targetInfo = `<div class="alert-target"><strong>${name}</strong>${pid}</div>`;
        }

        let metricParts = [];
        if (typeof details.cpu_percent === "number") {
            metricParts.push(`CPU: ${details.cpu_percent.toFixed(2)}%`);
        }
        if (typeof details.memory_mb === "number") {
            metricParts.push(`Memory: ${details.memory_mb.toFixed(2)} MB`);
        } else if (typeof details.memory_percent === "number") {
            metricParts.push(`Memory: ${details.memory_percent.toFixed(2)}%`);
        }
        const metricHtml = metricParts.length ? `<div class="alert-metric">${metricParts.join(" &bull; ")}</div>` : "";

        const reason = details.reason || alert.message || "";
        const reasonHtml = reason ? `<p class="alert-reason">${reason}</p>` : "";

        card.innerHTML = `
            <div class="alert-header">
                <strong>${formatLabel(alert.category)}</strong>
                <span class="table-badge risk-${threatRisk}">${threatLevel}</span>
            </div>
            ${targetInfo}
            ${metricHtml}
            ${reasonHtml}
            <small>${alert.source} | ${shortTime(alert.timestamp)}</small>
        `;
        container.appendChild(card);
    });

    if (!container.children.length) {
        const empty = document.createElement("article");
        empty.className = "alert-item success";
        empty.innerHTML = `
            <strong>No recent alerts</strong>
            <p>The platform has not recorded any anomalies or actions yet.</p>
            <small>Waiting for live telemetry.</small>
        `;
        container.appendChild(empty);
    }
}

async function refreshDashboard() {
    try {
        const [current, history, processData, alertData] = await Promise.all([
            fetchJson("/metrics/current"),
            fetchJson("/metrics/history?limit=30"),
            fetchJson("/processes"),
            fetchJson("/alerts?limit=20"),
        ]);

        setServiceStatus(current.status);
        setText("last-sample", shortTime(current.timestamp));
        setText("cpu-value", `${current.system.cpu_percent.toFixed(2)}%`);
        setText("memory-value", `${current.system.memory_percent.toFixed(2)}%`);
        setText("disk-value", `${current.system.disk_percent.toFixed(2)}%`);
        setText("process-count", `Processes: ${current.system.process_count}`);
        setText("alert-count", `${current.anomalies.length}`);
        setText("action-count", `Actions: ${current.actions.length}`);
        setText("cpu-threshold", `Threshold: ${current.thresholds.cpu_warning}%`);
        setText("memory-threshold", `Threshold: ${current.thresholds.memory_critical}%`);

        updateCharts(history.items);
        renderProcesses(processData.items);
        renderAlerts(alertData.items);
        notifyAnomalies(current.anomalies || []);
    } catch (error) {
        console.error(error);
        setServiceStatus("unavailable");
    }
}

if (notificationButton) {
    notificationButton.addEventListener("click", requestNotificationPermission);
}

updateNotificationButton();
refreshDashboard();
setInterval(refreshDashboard, 2000);
window.addEventListener("resize", () => activeCharts.forEach((chart) => chart.update()));
