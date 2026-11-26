/**
 * WEBFORTIFY - Detailed Security Analytics & Metric Visualizer
 */

let sevChart = null;
let catChart = null;
let timelineChart = null;

document.addEventListener("DOMContentLoaded", () => {
  loadFullAnalytics();
});

async function refreshAnalytics() {
  await loadFullAnalytics();
}

async function loadFullAnalytics() {
  try {
    const resp = await fetch("/api/analytics");
    const json = await resp.json();
    if (!json.success) return;

    const data = json.data;

    buildSeverityDonut(data.severity_distribution);
    buildCategoryBar(data.category_distribution);
    buildTimelineLine(data.timeline);
  } catch (err) {
    console.error("Failed to load analytics:", err);
  }
}

function buildSeverityDonut(dist) {
  const ctx = document.getElementById("analyticsSeverityChart");
  if (!ctx) return;
  if (sevChart) sevChart.destroy();

  const counts = [
    dist["Critical"] || 0,
    dist["High"] || 0,
    dist["Medium"] || 0,
    dist["Low"] || 0,
    dist["Info"] || 0
  ];
  const total = counts.reduce((a, b) => a + b, 0);

  sevChart = new Chart(ctx, {
    type: "polarArea",
    data: {
      labels: ["Critical", "High", "Medium", "Low", "Info"],
      datasets: [{
        data: total === 0 ? [0, 0, 0, 0, 1] : counts,
        backgroundColor: [
          "rgba(239, 68, 68, 0.75)",
          "rgba(249, 115, 22, 0.75)",
          "rgba(234, 179, 8, 0.75)",
          "rgba(16, 185, 129, 0.75)",
          "rgba(56, 189, 248, 0.75)"
        ],
        borderColor: "#0f1d32"
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: "right", labels: { color: "#94a3b8", font: { size: 11 } } }
      },
      scales: {
        r: {
          grid: { color: "rgba(30, 53, 87, 0.4)" },
          ticks: { backdropColor: "transparent", color: "#64748b" }
        }
      }
    }
  });
}

function buildCategoryBar(catData) {
  const ctx = document.getElementById("analyticsCategoryChart");
  if (!ctx) return;
  if (catChart) catChart.destroy();

  const labels = catData.labels.length > 0 ? catData.labels : ["No categories detected"];
  const values = catData.data.length > 0 ? catData.data : [0];

  catChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: labels,
      datasets: [{
        label: "Findings by Category",
        data: values,
        backgroundColor: "rgba(0, 242, 254, 0.65)",
        borderColor: "#00f2fe",
        borderWidth: 1,
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      indexAxis: "y",
      plugins: {
        legend: { display: false }
      },
      scales: {
        x: {
          grid: { color: "rgba(30, 53, 87, 0.3)" },
          ticks: { color: "#64748b", stepSize: 1 }
        },
        y: {
          grid: { display: false },
          ticks: { color: "#f1f5f9", font: { size: 11 } }
        }
      }
    }
  });
}

function buildTimelineLine(timeline) {
  const ctx = document.getElementById("analyticsTimelineChart");
  if (!ctx) return;
  if (timelineChart) timelineChart.destroy();

  const labels = timeline.labels.length > 0 ? timeline.labels : ["Initial State"];
  const scores = timeline.scores.length > 0 ? timeline.scores : [100];
  const findings = timeline.findings.length > 0 ? timeline.findings : [0];

  timelineChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: labels,
      datasets: [
        {
          label: "Security Score (0-100)",
          data: scores,
          borderColor: "#00f2fe",
          backgroundColor: "rgba(0, 242, 254, 0.08)",
          fill: true,
          tension: 0.25,
          yAxisID: "y"
        },
        {
          label: "Findings Count",
          data: findings,
          borderColor: "#ef4444",
          backgroundColor: "rgba(239, 68, 68, 0.08)",
          fill: true,
          tension: 0.25,
          yAxisID: "y1"
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: {
          grid: { color: "rgba(30, 53, 87, 0.3)" },
          ticks: { color: "#64748b" }
        },
        y: {
          type: "linear",
          position: "left",
          min: 0,
          max: 100,
          grid: { color: "rgba(30, 53, 87, 0.3)" },
          ticks: { color: "#00f2fe" }
        },
        y1: {
          type: "linear",
          position: "right",
          min: 0,
          suggestedMax: 10,
          grid: { drawOnChartArea: false },
          ticks: { color: "#ef4444" }
        }
      },
      plugins: {
        legend: { labels: { color: "#94a3b8", font: { size: 11 } } }
      }
    }
  });
}
