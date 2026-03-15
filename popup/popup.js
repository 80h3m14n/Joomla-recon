const scanBtn = document.getElementById("scan-btn");
const exportBtn = document.getElementById("export-btn");
const settingsBtn = document.getElementById("settings-btn");
const highCriticalOnly = document.getElementById("high-critical-only");
const reloadPageBtn = document.getElementById("reload-page-btn");
const statusText = document.getElementById("status-text");
const results = document.getElementById("results");
const loading = document.getElementById("loading");
const statusCard = document.getElementById("status-card");
const metricsCard = document.getElementById("metrics-card");
const methodsCard = document.getElementById("methods-card");
const findingsCard = document.getElementById("findings-card");
const errorCard = document.getElementById("error-card");
const connectionHelpCard = document.getElementById("connection-help");
let lastScanResult = null;
let lastActiveTabId = null;

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeLinkUrl(url) {
  if (!url) {
    return "";
  }

  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return "";
  } catch {
    return "";
  }
}

function setScanState({ loadingState, hasResults, hasError }) {
  scanBtn.disabled = loadingState;
  exportBtn.disabled = loadingState || !hasResults;
  reloadPageBtn.disabled = loadingState;
  loading.classList.toggle("hidden", !loadingState);
  results.classList.toggle("hidden", !hasResults);
  metricsCard.classList.toggle("hidden", !hasResults);
  methodsCard.classList.toggle("hidden", !hasResults);
  findingsCard.classList.toggle("hidden", !hasResults);
  errorCard.classList.toggle("hidden", !hasError);
}

function setConnectionHelpVisible(isVisible) {
  connectionHelpCard.classList.toggle("hidden", !isVisible);
}

function severityClass(severity) {
  const normalized = (severity || "Info").toLowerCase();
  if (normalized === "critical") return "sev-critical";
  if (normalized === "high") return "sev-high";
  if (normalized === "medium") return "sev-medium";
  if (normalized === "low") return "sev-low";
  return "sev-info";
}

function formatTimestamp(timestamp) {
  if (!timestamp) {
    return "Waiting for scan";
  }
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return "Waiting for scan";
  }
  return date.toLocaleString();
}

function renderMethods(methods = []) {
  const methodsList = document.getElementById("methods-list");
  methodsList.innerHTML = "";

  let positiveCount = 0;
  for (const method of methods) {
    if (method.detected) {
      positiveCount += 1;
    }

    const item = document.createElement("article");
    item.className = "method-item";

    const statusClass = method.detected ? "status-positive" : "status-negative";
    const statusText = method.detected ? "detected" : "not detected";

    item.innerHTML = `
      <div class="method-head">
        <span class="method-name">${escapeHtml(method.name)}</span>
        <span class="method-status ${statusClass}">${statusText}</span>
      </div>
      <p class="method-details">${escapeHtml(method.details || "No details")}</p>
    `;

    methodsList.appendChild(item);
  }

  document.getElementById("methods-hit-count").textContent =
    `${positiveCount} / ${methods.length || 12} positive`;
}

function isHighOrCritical(finding) {
  const severity = (finding?.severity || "").toLowerCase();
  return severity === "critical" || severity === "high";
}

function renderFindings(findings = []) {
  const findingsList = document.getElementById("findings-list");
  findingsList.innerHTML = "";

  const filteredFindings = highCriticalOnly.checked
    ? findings.filter((finding) => isHighOrCritical(finding))
    : findings;

  const countSuffix = highCriticalOnly.checked
    ? `${filteredFindings.length} shown / ${findings.length} total`
    : `${findings.length} item(s)`;

  if (filteredFindings.length === 0) {
    const emptyMessage = highCriticalOnly.checked
      ? "No Critical/High findings in current results."
      : "No risky exposure was identified by the configured checks.";

    findingsList.innerHTML = `
      <article class="finding-item">
        <div class="finding-head">
          <span class="finding-type">No findings</span>
          <span class="finding-severity sev-info">Info</span>
        </div>
        <p class="finding-message">${escapeHtml(emptyMessage)}</p>
      </article>
    `;
  } else {
    for (const finding of filteredFindings) {
      const item = document.createElement("article");
      item.className = "finding-item";

      const showLocation =
        (finding.severity || "").toLowerCase() === "critical" &&
        finding.locationUrl;

      const resolvedLocationUrl = safeLinkUrl(finding.locationUrl);

      const locationBlock =
        showLocation && resolvedLocationUrl
          ? `<p class="finding-location">Location: <a href="${escapeHtml(resolvedLocationUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(finding.locationPath || resolvedLocationUrl)}</a></p>`
          : "";

      const cveLinks = Array.isArray(finding.cveLinks) ? finding.cveLinks : [];
      const cveBlock = cveLinks.length
        ? `<p class="finding-cves">CVEs: ${cveLinks
            .slice(0, 4)
            .map(
              (link) =>
                `<a href="${escapeHtml(safeLinkUrl(link.url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.id || "CVE")}</a>`,
            )
            .join(", ")}</p>`
        : "";

      item.innerHTML = `
        <div class="finding-head">
          <span class="finding-type">${escapeHtml(finding.type)}</span>
          <span class="finding-severity ${severityClass(finding.severity)}">${escapeHtml(finding.severity || "Info")}</span>
        </div>
        <p class="finding-message">${escapeHtml(finding.msg || "No message")}</p>
        <p class="finding-reco">${escapeHtml(finding.recommendation || "No recommendation provided.")}</p>
        ${cveBlock}
        ${locationBlock}
      `;

      findingsList.appendChild(item);
    }
  }

  document.getElementById("findings-count").textContent = countSuffix;
}

function renderMetrics(metrics = {}) {
  const scansByWeek = metrics?.totalScansPerWeek || {};
  const latestWeekKey = Object.keys(scansByWeek).sort().pop();
  const totalScansWeek = latestWeekKey ? scansByWeek[latestWeekKey] : 0;

  document.getElementById("metric-total-scans-week").textContent = String(
    totalScansWeek || 0,
  );
  document.getElementById("metric-detection-rate").textContent =
    `${metrics?.joomlaDetectionRate ?? 0}%`;
  document.getElementById("metric-average-findings").textContent = String(
    metrics?.averageFindingsPerSite ?? 0,
  );
  document.getElementById("metric-high-severity-rate").textContent =
    `${metrics?.highSeverityFindingRate ?? 0}%`;
}

function displayResults(data) {
  lastScanResult = data || null;
  const target = data?.origin || "Current tab";
  const version = data?.version || "Unknown";
  const joomlaState = data?.isJoomla ? "Likely Joomla" : "Not confirmed";

  document.getElementById("target-url").textContent = target;
  document.getElementById("joomla-state").textContent = joomlaState;
  document.getElementById("joomla-version").textContent = version;
  document.getElementById("risk-score").textContent =
    `${data?.riskScore || 0} / 100`;
  document.getElementById("detection-summary").textContent =
    data?.summary || "No Joomla fingerprints found.";
  document.getElementById("confidence-value").textContent =
    `${data?.confidence || 0}%`;
  document.getElementById("scan-time").textContent = formatTimestamp(
    data?.scannedAt,
  );

  renderMethods(data?.methods || []);
  renderFindings(data?.findings || []);
  renderMetrics(data?.metrics || {});
}

function exportLastScanResult() {
  if (!lastScanResult) {
    return;
  }

  const payload = JSON.stringify(lastScanResult, null, 2);
  const blob = new Blob([payload], { type: "application/json" });
  const fileName = `joomla-recon-scan-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
}

scanBtn.addEventListener("click", async () => {
  setScanState({ loadingState: true, hasResults: false, hasError: false });
  setConnectionHelpVisible(false);

  try {
    const [tab] = await chrome.tabs.query({
      active: true,
      currentWindow: true,
    });

    if (!tab?.id) {
      throw new Error("No active tab available.");
    }

    lastActiveTabId = tab.id;

    const response = await chrome.tabs.sendMessage(tab.id, {
      action: "startJoomScan",
    });

    if (response?.error) {
      throw new Error(response.error);
    }

    displayResults(response || {});
    setScanState({ loadingState: false, hasResults: true, hasError: false });
  } catch (err) {
    console.error(err);
    lastScanResult = null;

    const rawError = err?.message || "Error: make sure you are on a webpage.";
    statusText.textContent = rawError;

    const isConnectionError =
      /Could not establish connection/i.test(rawError) ||
      /Receiving end does not exist/i.test(rawError);

    setConnectionHelpVisible(isConnectionError);
    setScanState({ loadingState: false, hasResults: false, hasError: true });
  }
});

exportBtn.addEventListener("click", exportLastScanResult);
highCriticalOnly.addEventListener("change", () => {
  renderFindings(lastScanResult?.findings || []);
});
settingsBtn.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

reloadPageBtn.addEventListener("click", async () => {
  try {
    let tabId = lastActiveTabId;

    if (!tabId) {
      const [activeTab] = await chrome.tabs.query({
        active: true,
        currentWindow: true,
      });
      tabId = activeTab?.id || null;
    }

    if (!tabId) {
      statusText.textContent = "Could not locate active tab to reload.";
      return;
    }

    await chrome.tabs.reload(tabId);
    statusText.textContent = "Page reloaded. Run scan again in a second.";
  } catch (error) {
    statusText.textContent =
      error?.message || "Failed to reload page. Please reload manually.";
  }
});

setScanState({ loadingState: false, hasResults: false, hasError: false });
setConnectionHelpVisible(false);
statusCard.classList.remove("hidden");
