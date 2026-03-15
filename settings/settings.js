const DEFAULT_OPTIONS = {
  timeoutMs: 5000,
  enableApiDocCrawl: true,
  enableDatabaseDetection: true,
  enableDifferentialProbing: false,
  usernameLeakageSeverity: "Critical",
};

const apiDocInput = document.getElementById("enable-api-doc-crawl");
const databaseInput = document.getElementById("enable-database-detection");
const differentialProbeInput = document.getElementById(
  "enable-differential-probing",
);
const timeoutInput = document.getElementById("timeout-ms");
const severityInput = document.getElementById("username-severity");
const saveBtn = document.getElementById("save-btn");
const resetBtn = document.getElementById("reset-btn");
const updateDbBtn = document.getElementById("update-db-btn");
const dbMetaText = document.getElementById("db-meta");
const statusText = document.getElementById("status");

function setStatus(text) {
  statusText.textContent = text;
}

function applyToForm(options) {
  apiDocInput.checked = !!options.enableApiDocCrawl;
  databaseInput.checked = !!options.enableDatabaseDetection;
  differentialProbeInput.checked = !!options.enableDifferentialProbing;
  timeoutInput.value = options.timeoutMs;
  severityInput.value = options.usernameLeakageSeverity;
}

function readFromForm() {
  const timeoutMs = Math.max(
    1000,
    Math.min(20000, Number(timeoutInput.value) || DEFAULT_OPTIONS.timeoutMs),
  );

  return {
    enableApiDocCrawl: apiDocInput.checked,
    enableDatabaseDetection: databaseInput.checked,
    enableDifferentialProbing: differentialProbeInput.checked,
    timeoutMs,
    usernameLeakageSeverity: severityInput.value,
  };
}

function loadSettings() {
  chrome.storage.sync.get(DEFAULT_OPTIONS, (stored) => {
    if (chrome.runtime.lastError) {
      setStatus("Failed to load settings.");
      applyToForm(DEFAULT_OPTIONS);
      return;
    }
    applyToForm({ ...DEFAULT_OPTIONS, ...stored });
    setStatus("Settings loaded.");
  });
}

function setDbMeta(meta) {
  if (!meta) {
    dbMetaText.textContent = "No dynamic DB update has been applied yet.";
    return;
  }

  const source = meta.source || "unknown source";
  const updatedAt = meta.updatedAt
    ? new Date(meta.updatedAt).toLocaleString()
    : "unknown time";

  dbMetaText.textContent = `Dynamic DB active from ${source}, last updated ${updatedAt}.`;
}

function loadDbMetadata() {
  chrome.runtime.sendMessage({ action: "getDynamicVulnerabilityDb" }, (res) => {
    if (chrome.runtime.lastError) {
      setDbMeta(null);
      return;
    }
    setDbMeta(res?.meta || null);
  });
}

function updateDynamicDb() {
  setStatus("Updating vulnerability database...");
  updateDbBtn.disabled = true;

  chrome.runtime.sendMessage(
    { action: "updateDynamicVulnerabilityDb" },
    (res) => {
      updateDbBtn.disabled = false;

      if (chrome.runtime.lastError) {
        setStatus(`DB update failed: ${chrome.runtime.lastError.message}`);
        return;
      }

      if (!res?.ok) {
        setStatus(`DB update failed: ${res?.error || "Unknown error"}`);
        return;
      }

      setStatus("Dynamic vulnerability database updated successfully.");
      setDbMeta({ source: res.source, updatedAt: res.updatedAt });
    },
  );
}

function saveSettings() {
  const options = readFromForm();
  chrome.storage.sync.set(options, () => {
    if (chrome.runtime.lastError) {
      setStatus("Failed to save settings.");
      return;
    }
    setStatus("Settings saved.");
  });
}

function resetDefaults() {
  chrome.storage.sync.set(DEFAULT_OPTIONS, () => {
    if (chrome.runtime.lastError) {
      setStatus("Failed to reset settings.");
      return;
    }
    applyToForm(DEFAULT_OPTIONS);
    setStatus("Defaults restored.");
  });
}

saveBtn.addEventListener("click", saveSettings);
resetBtn.addEventListener("click", resetDefaults);
updateDbBtn.addEventListener("click", updateDynamicDb);

loadSettings();
loadDbMetadata();
