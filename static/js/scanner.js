/**
 * WEBFORTIFY GPT - Asynchronous Scan Controller & Live Polling Monitor
 */

let activeScanId = null;
let pollTimer = null;
let seenFindingIds = new Set();

async function startScan() {
  const targetUrl = document.getElementById("targetUrl").value.trim();
  const scanModeEl = document.querySelector('input[name="scanProfile"]:checked');
  const scanMode = scanModeEl ? scanModeEl.value : "basic";
  const authCheckbox = document.getElementById("authConfirmCheckbox");
  const startBtn = document.getElementById("startScanBtn");
  const errorAlert = document.getElementById("scanErrorAlert");
  const errorMsg = document.getElementById("scanErrorMsg");

  errorAlert.style.display = "none";

  if (!authCheckbox.checked) {
    errorMsg.textContent = "You must confirm you have authorization to scan this website.";
    errorAlert.style.display = "block";
    return;
  }

  startBtn.disabled = true;
  startBtn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Initializing...';

  try {
    const response = await fetch("/api/scan/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url: targetUrl,
        scan_mode: scanMode,
        is_authorized: true
      })
    });

    const data = await response.json();

    if (!data.success) {
      errorMsg.textContent = data.error || "Failed to start security scan.";
      errorAlert.style.display = "block";
      startBtn.disabled = false;
      startBtn.innerHTML = '<i class="bi bi-play-circle-fill"></i> START SECURITY SCAN';
      return;
    }

    activeScanId = data.scan_id;
    seenFindingIds.clear();

    // Switch UI to Live Monitor Mode
    document.getElementById("scanConfigCard").style.display = "none";
    document.getElementById("scanMonitorCard").style.display = "block";
    document.getElementById("liveScanId").textContent = activeScanId;
    document.getElementById("monitorTargetUrl").textContent = data.target_url;
    document.getElementById("monitorScanMode").textContent = scanMode.toUpperCase();
    document.getElementById("scanCompletedActions").style.display = "none";
    document.getElementById("liveFindingsList").innerHTML = "";
    document.getElementById("liveFindingsCount").textContent = "0";

    // Start background status polling
    pollTimer = setInterval(pollScanStatus, 1000);
    pollScanStatus(); // Immediate first poll

  } catch (err) {
    errorMsg.textContent = "Network error communicating with the scanner engine: " + err.message;
    errorAlert.style.display = "block";
    startBtn.disabled = false;
    startBtn.innerHTML = '<i class="bi bi-play-circle-fill"></i> START SECURITY SCAN';
  }
}

async function pollScanStatus() {
  if (!activeScanId) return;

  try {
    const response = await fetch(`/api/scan/${activeScanId}/status`);
    const data = await response.json();

    if (!data.success) {
      clearInterval(pollTimer);
      return;
    }

    const scan = data.scan;
    const progress = scan.progress || 0;
    const stage = scan.current_stage || "Scanning...";
    const status = scan.status;

    // Update Progress Bar
    document.getElementById("progressBarFill").style.width = `${progress}%`;
    document.getElementById("progressPercentageText").textContent = `${progress}%`;
    document.getElementById("currentStageText").textContent = stage;
    document.getElementById("liveFindingsCount").textContent = data.findings_count || 0;

    // Highlight current active stage
    updateStageTracker(progress);

    // Stream recent findings
    if (data.recent_findings) {
      appendLiveFindings(data.recent_findings);
    }

    // Check Terminal States
    if (status === "completed") {
      clearInterval(pollTimer);
      handleScanFinished(scan, true);
    } else if (status === "failed") {
      clearInterval(pollTimer);
      handleScanFinished(scan, false);
    } else if (status === "stopped") {
      clearInterval(pollTimer);
      document.getElementById("scanStatusTitle").textContent = "Scan Stopped by User";
    }

  } catch (err) {
    console.error("Error polling scan status:", err);
  }
}

function updateStageTracker(progress) {
  const stageMap = [
    { id: "stage-1", threshold: 10 },
    { id: "stage-2", threshold: 25 },
    { id: "stage-3", threshold: 40 },
    { id: "stage-4", threshold: 55 },
    { id: "stage-5", threshold: 65 },
    { id: "stage-6", threshold: 75 },
    { id: "stage-7", threshold: 85 },
    { id: "stage-8", threshold: 98 }
  ];

  stageMap.forEach(s => {
    const el = document.getElementById(s.id);
    if (!el) return;

    if (progress >= s.threshold) {
      el.className = "stage-step completed";
      el.querySelector("i").className = "bi bi-check-circle-fill";
    } else if (progress >= (s.threshold - 15) && progress < s.threshold) {
      el.className = "stage-step active";
      el.querySelector("i").className = "bi bi-arrow-repeat";
    } else {
      el.className = "stage-step";
      el.querySelector("i").className = "bi bi-circle";
    }
  });
}

function appendLiveFindings(findings) {
  const container = document.getElementById("liveFindingsList");
  findings.forEach(f => {
    if (!seenFindingIds.has(f.id)) {
      seenFindingIds.add(f.id);

      const sev = (f.severity || "Low").toLowerCase();
      const sevClass = sev === "critical" ? "badge-critical" :
                       sev === "high" ? "badge-high" :
                       sev === "medium" ? "badge-medium" : "badge-low";

      const item = document.createElement("div");
      item.style.cssText = "display:flex; justify-content:space-between; align-items:center; background:rgba(255,255,255,0.02); padding:6px 12px; border-radius:6px; font-size:12px; border:1px solid rgba(255,255,255,0.05);";
      item.innerHTML = `
        <span style="color:#f1f5f9; display:flex; align-items:center; gap:8px;">
          <i class="bi bi-bug" style="color:var(--accent-cyan);"></i>
          ${f.name}
        </span>
        <span class="badge ${sevClass}">${f.severity}</span>
      `;
      container.prepend(item);
    }
  });
}

function handleScanFinished(scan, isSuccess) {
  document.getElementById("cancelScanBtn").style.display = "none";

  if (isSuccess) {
    document.getElementById("scanStatusTitle").textContent = "Scan Completed";
    document.getElementById("scanStatusTitle").style.color = "#10b981";
    document.getElementById("scanCompletedActions").style.display = "block";
    document.getElementById("viewFindingsBtn").href = `/vulnerabilities?scan_id=${scan.id}`;
    document.getElementById("downloadPdfBtn").href = `/api/report/${scan.id}/pdf`;
    const askGptBtn = document.getElementById("askGptBtn");
    if (askGptBtn) {
      askGptBtn.href = `/assistant?scan_id=${scan.id}`;
    }
  } else {
    document.getElementById("scanStatusTitle").textContent = "Scan Terminated with Error";
    document.getElementById("scanStatusTitle").style.color = "var(--sev-critical)";
    const errAlert = document.getElementById("scanErrorAlert");
    document.getElementById("scanErrorMsg").textContent = scan.error_message || "The security scan encountered an error.";
    errAlert.style.display = "block";
    document.getElementById("scanCompletedActions").style.display = "block";
    document.getElementById("viewFindingsBtn").style.display = "none";
    document.getElementById("downloadPdfBtn").style.display = "none";
  }
}

async function cancelCurrentScan() {
  if (!activeScanId) return;
  if (!confirm("Are you sure you want to cancel the active security scan?")) return;

  try {
    await fetch(`/api/scan/${activeScanId}/cancel`, { method: "POST" });
    document.getElementById("scanStatusTitle").textContent = "Cancelling scan...";
  } catch (err) {
    console.error("Cancel failed:", err);
  }
}

function resetScanForm() {
  clearInterval(pollTimer);
  activeScanId = null;
  document.getElementById("scanMonitorCard").style.display = "none";
  document.getElementById("scanConfigCard").style.display = "block";
  document.getElementById("startScanBtn").disabled = false;
  document.getElementById("startScanBtn").innerHTML = '<i class="bi bi-play-circle-fill"></i> START SECURITY SCAN';
  document.getElementById("cancelScanBtn").style.display = "inline-flex";
}
