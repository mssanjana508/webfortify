/**
 * WEBFORTIFY - Dashboard Visualizations & Live Telemetry
 */

let severityDonutChart = null;
let scanTimelineChart = null;

document.addEventListener("DOMContentLoaded", () => {
  initDashboardCharts();
});

async function initDashboardCharts() {
  try {
    const response = await fetch("/api/analytics");
    const json = await response.json();
    if (!json.success) return;

    const analytics = json.data;
    renderSeverityDonut(analytics.severity_distribution);
    renderScanTimeline(analytics.timeline);
  } catch (err) {
    console.error("Failed to load dashboard chart analytics:", err);
  }
}

function renderSeverityDonut(distribution) {
  const ctx = document.getElementById("severityDonutChart");
  if (!ctx) return;

  const dataValues = [
    distribution["Critical"] || 0,
    distribution["High"] || 0,
    distribution["Medium"] || 0,
    distribution["Low"] || 0,
    distribution["Info"] || 0
  ];

  const total = dataValues.reduce((a, b) => a + b, 0);

  severityDonutChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium", "Low", "Informational"],
      datasets: [{
        data: total === 0 ? [0, 0, 0, 0, 1] : dataValues,
        backgroundColor: [
          "#ef4444", // Critical
          "#f97316", // High
          "#eab308", // Medium
          "#10b981", // Low
          "#38bdf8"  // Info
        ],
        borderColor: "#0f1d32",
        borderWidth: 2,
        hoverOffset: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: "#94a3b8",
            font: { family: "Inter", size: 11 },
            boxWidth: 12
          }
        },
        tooltip: {
          backgroundColor: "#0d1b2a",
          titleColor: "#f1f5f9",
          bodyColor: "#94a3b8",
          borderColor: "#1e3557",
          borderWidth: 1
        }
      },
      cutout: "68%"
    }
  });
}

function renderScanTimeline(timeline) {
  const ctx = document.getElementById("scanTimelineChart");
  if (!ctx) return;

  const labels = timeline.labels.length > 0 ? timeline.labels : ["No scans executed yet"];
  const scores = timeline.scores.length > 0 ? timeline.scores : [100];
  const findings = timeline.findings.length > 0 ? timeline.findings : [0];

  scanTimelineChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: labels,
      datasets: [
        {
          label: "Security Score (0-100)",
          data: scores,
          borderColor: "#00f2fe",
          backgroundColor: "rgba(0, 242, 254, 0.1)",
          borderWidth: 2,
          tension: 0.3,
          fill: true,
          yAxisID: "y"
        },
        {
          label: "Vulnerabilities Found",
          data: findings,
          borderColor: "#f97316",
          backgroundColor: "rgba(249, 115, 22, 0.1)",
          borderWidth: 2,
          tension: 0.3,
          fill: false,
          yAxisID: "y1"
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: {
        mode: "index",
        intersect: false
      },
      scales: {
        x: {
          grid: { color: "rgba(30, 53, 87, 0.3)" },
          ticks: { color: "#64748b", font: { size: 10 } }
        },
        y: {
          type: "linear",
          display: true,
          position: "left",
          min: 0,
          max: 100,
          grid: { color: "rgba(30, 53, 87, 0.3)" },
          ticks: { color: "#00f2fe", font: { size: 10 } }
        },
        y1: {
          type: "linear",
          display: true,
          position: "right",
          min: 0,
          suggestedMax: 10,
          grid: { drawOnChartArea: false },
          ticks: { color: "#f97316", font: { size: 10 } }
        }
      },
      plugins: {
        legend: {
          position: "top",
          labels: { color: "#94a3b8", font: { size: 11 }, boxWidth: 12 }
        }
      }
    }
  });
}
