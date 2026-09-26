const form = document.querySelector("#scan-form");
const targetInput = document.querySelector("#target");
const aiEnabled = document.querySelector("#ai-enabled");
const scanModeInputs = document.querySelectorAll('input[name="scan-mode"]');
const activeOptions = document.querySelector("#active-options");
const activeProfile = document.querySelector("#active-profile");
const authorizationConfirmed = document.querySelector("#authorization-confirmed");
const modeBadge = document.querySelector("#mode-badge");
const safetyNote = document.querySelector("#safety-note");
const scanButton = document.querySelector("#scan-button");
const loadingPanel = document.querySelector("#loading-panel");
const loadingTitle = document.querySelector("#loading-title");
const loadingText = document.querySelector("#loading-text");
const errorPanel = document.querySelector("#error-panel");
const resultsPanel = document.querySelector("#results");
const findingsList = document.querySelector("#findings-list");
const downloadHtml = document.querySelector("#download-html");
const downloadJson = document.querySelector("#download-json");
const aiStatus = document.querySelector("#ai-status");
const historyList = document.querySelector("#history-list");
const refreshHistoryButton = document.querySelector("#refresh-history");

const ACTIVE_PROFILE_TARGETS = {
  dvwa: "http://127.0.0.1:4280/login.php",
  nuclei: "http://127.0.0.1:4280/login.php",
  second_order: "http://127.0.0.1:9001/",
  wpscan: "http://127.0.0.1:8081/wp-login.php",
};


function selectedScanMode() {
  const selected = document.querySelector('input[name="scan-mode"]:checked');
  return selected?.value || "passive";
}

function updateScanModeUi() {
  const mode = selectedScanMode();
  const active = mode === "authorized_active";

  activeOptions.hidden = !active;
  activeProfile.required = active;
  authorizationConfirmed.required = active;

  if (!active) {
    activeProfile.value = "";
    authorizationConfirmed.checked = false;
    modeBadge.textContent = "Passive Safe Mode";
    safetyNote.textContent =
      "Passive mode accepts public HTTP(S) targets only. Private, loopback, link-local, and reserved addresses are blocked. AI never decides whether a vulnerability exists and does not change Risk Scores.";
    targetInput.placeholder = "https://example.com";
    return;
  }

  modeBadge.textContent = "Authorized Active Mode";
  safetyNote.textContent =
    "Active mode is restricted to dedicated local labs. Explicit authorization confirmation and the correct lab profile are required.";
  targetInput.placeholder = "http://127.0.0.1:4280/login.php";
}

function updateActiveProfileTarget() {
  if (selectedScanMode() !== "authorized_active") {
    return;
  }

  const target = ACTIVE_PROFILE_TARGETS[activeProfile.value];

  if (target) {
    targetInput.value = target;
  }
}

function setLoading(isLoading, useAi = false, mode = "passive") {
  scanButton.disabled = isLoading;
  scanButton.classList.toggle("loading", isLoading);
  loadingPanel.hidden = !isLoading;

  if (isLoading) {
    const active = mode === "authorized_active";

    loadingTitle.textContent = useAi
      ? "Scanning and analyzing..."
      : active
        ? "Running authorized active scan..."
        : "Scanning target...";

    loadingText.textContent = active
      ? "Running the selected controlled local-lab profile, merging findings, and calculating risk."
      : useAi
        ? "Running passive checks, calculating risk, then enriching eligible findings with local Ollama."
        : "Collecting HTTP metadata, security headers, cookies, TLS information, and risk evidence.";
  }
}

function showError(message) {
  errorPanel.textContent = message;
  errorPanel.hidden = false;
}

function clearError() {
  errorPanel.hidden = true;
  errorPanel.textContent = "";
}

function text(value, fallback = "-") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function setText(selector, value, fallback = "-") {
  document.querySelector(selector).textContent = text(value, fallback);
}

function riskClass(label) {
  return `risk-${String(label || "informational").toLowerCase()}`;
}

function createChip(label, className = "") {
  const chip = document.createElement("span");
  chip.className = `chip ${className}`.trim();
  chip.textContent = label;
  return chip;
}

function addDetail(container, titleText, bodyText, className = "") {
  if (!bodyText) return;
  const block = document.createElement("div");
  if (className) block.className = className;
  const title = document.createElement("strong");
  title.textContent = titleText;
  const body = document.createElement("p");
  body.textContent = bodyText;
  block.append(title, body);
  container.appendChild(block);
}

function renderFinding(finding) {
  const article = document.createElement("article");
  article.className = "finding";

  const top = document.createElement("div");
  top.className = "finding-top";
  const headingWrap = document.createElement("div");
  const title = document.createElement("h4");
  title.textContent = text(finding.title, "Untitled finding");
  headingWrap.appendChild(title);

  const meta = document.createElement("div");
  meta.className = "finding-meta";
  meta.appendChild(createChip(text(finding.risk_label, "Informational"), riskClass(finding.risk_label)));
  meta.appendChild(createChip(`Score ${text(finding.risk_score, "-")}`));
  meta.appendChild(createChip(text(finding.confidence, "Unknown")));
  if (finding.category) meta.appendChild(createChip(finding.category));
  if (finding.cwe) meta.appendChild(createChip(finding.cwe));
  if (finding.owasp_top10) {
    meta.appendChild(createChip(`OWASP ${finding.owasp_top10}`));
  }
  if (finding.ai_explanation) meta.appendChild(createChip("AI Enriched", "ai-chip"));

  headingWrap.appendChild(meta);
  top.appendChild(headingWrap);
  article.appendChild(top);

  const details = document.createElement("div");
  details.className = "finding-details";
  addDetail(details, "Evidence", text(finding.evidence, "No evidence provided."));
  addDetail(details, "Scanner Remediation", text(finding.remediation, "No remediation provided."));
  article.appendChild(details);

  if (finding.ai_explanation) {
    const aiSection = document.createElement("div");
    aiSection.className = "ai-analysis";
    const aiHeading = document.createElement("h5");
    aiHeading.textContent = "AI Analysis";
    aiSection.appendChild(aiHeading);
    addDetail(aiSection, "Explanation", finding.ai_explanation);
    addDetail(aiSection, "Potential Impact", finding.ai_potential_impact);
    addDetail(aiSection, "Recommended Remediation", finding.ai_recommended_remediation);
    article.appendChild(aiSection);
  }

  return article;
}

function configureDownloads(downloads) {
  const htmlUrl = downloads?.html;
  const jsonUrl = downloads?.json;
  if (htmlUrl) { downloadHtml.href = htmlUrl; downloadHtml.hidden = false; }
  else { downloadHtml.removeAttribute("href"); downloadHtml.hidden = true; }
  if (jsonUrl) { downloadJson.href = jsonUrl; downloadJson.hidden = false; }
  else { downloadJson.removeAttribute("href"); downloadJson.hidden = true; }
}

function renderAiStatus(ai) {
  if (!ai?.enabled) {
    aiStatus.hidden = true;
    aiStatus.textContent = "";
    return;
  }
  const errors = Array.isArray(ai.errors) ? ai.errors.length : 0;
  aiStatus.hidden = false;
  aiStatus.textContent = errors
    ? `AI: ${ai.enriched || 0} enriched · ${errors} error${errors === 1 ? "" : "s"}`
    : `AI: ${ai.enriched || 0} enriched`;
}

function renderResults(data) {
  resultsPanel.hidden = false;
  setText("#result-target", data.target, "Scan results");
  setText("#http-status", `HTTP ${text(data.recon?.status_code, "-")}`);
  setText("#count-total", data.summary?.total ?? 0, "0");
  setText("#count-critical", data.summary?.Critical ?? 0, "0");
  setText("#count-high", data.summary?.High ?? 0, "0");
  setText("#count-medium", data.summary?.Medium ?? 0, "0");
  setText("#count-low", data.summary?.Low ?? 0, "0");
  setText("#count-informational", data.summary?.Informational ?? 0, "0");
  setText("#recon-hostname", data.recon?.hostname);
  setText("#recon-scheme", data.recon?.scheme);
  setText("#recon-title", data.recon?.page_title);
  setText("#recon-links", data.recon?.links_found ?? 0, "0");
  setText("#recon-forms", data.recon?.forms_found ?? 0, "0");
  setText("#recon-url", data.recon?.final_url);

  configureDownloads(data.downloads);
  renderAiStatus(data.ai);

  const findings = Array.isArray(data.findings) ? data.findings : [];
  setText("#finding-count-label", `${findings.length} ${findings.length === 1 ? "finding" : "findings"}`);
  findingsList.replaceChildren();
  if (!findings.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No findings were returned for this scan.";
    findingsList.appendChild(empty);
  } else {
    findings.forEach((finding) => findingsList.appendChild(renderFinding(finding)));
  }

  resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

function formatDate(value) {
  if (!value) return "Unknown time";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

async function deleteSavedScan(scan) {
  const confirmed = window.confirm(
    `Delete saved scan for ${text(scan.target, "this target")}?\n\nThis will permanently remove its saved HTML and JSON reports.`
  );

  if (!confirmed) return;

  const response = await fetch(`/api/scans/${scan.scan_id}`, {
    method: "DELETE",
  });

  let body = null;
  try { body = await response.json(); } catch { body = null; }

  if (!response.ok) {
    throw new Error(body?.detail || `Delete failed with HTTP ${response.status}.`);
  }
}

function renderHistory(scans) {
  historyList.replaceChildren();

  if (!Array.isArray(scans) || !scans.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No saved scans yet.";
    historyList.appendChild(empty);
    return;
  }

  scans.forEach((scan) => {
    const row = document.createElement("article");
    row.className = "history-row";

    const main = document.createElement("div");
    main.className = "history-main";

    const target = document.createElement("strong");
    target.className = "history-target";
    target.textContent = text(scan.target, "Unknown target");

    const meta = document.createElement("div");
    meta.className = "history-meta";
    const medium = scan.risk_summary?.Medium ?? 0;
    const high = scan.risk_summary?.High ?? 0;
    const critical = scan.risk_summary?.Critical ?? 0;
    meta.textContent = `${formatDate(scan.generated_at)} · ${scan.total_findings ?? 0} findings · C ${critical} / H ${high} / M ${medium} · AI ${scan.ai_enriched ?? 0}`;

    main.append(target, meta);

    const actions = document.createElement("div");
    actions.className = "history-actions";

    if (scan.downloads?.html) {
      const html = document.createElement("a");
      html.className = "download-link";
      html.href = scan.downloads.html;
      html.download = "";
      html.textContent = "HTML";
      actions.appendChild(html);
    }

    if (scan.downloads?.json) {
      const json = document.createElement("a");
      json.className = "download-link secondary";
      json.href = scan.downloads.json;
      json.download = "";
      json.textContent = "JSON";
      actions.appendChild(json);
    }

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "history-delete";
    deleteButton.textContent = "Delete";
    deleteButton.addEventListener("click", async () => {
      deleteButton.disabled = true;
      try {
        await deleteSavedScan(scan);
        await loadHistory();
      } catch (error) {
        showError(error instanceof Error ? error.message : "Unable to delete saved scan.");
      } finally {
        deleteButton.disabled = false;
      }
    });
    actions.appendChild(deleteButton);

    row.append(main, actions);
    historyList.appendChild(row);
  });
}

async function loadHistory() {
  refreshHistoryButton.disabled = true;

  try {
    const response = await fetch("/api/scans/history?limit=10");
    if (!response.ok) throw new Error(`History failed with HTTP ${response.status}.`);
    const body = await response.json();
    renderHistory(body.scans);
  } catch (error) {
    historyList.replaceChildren();
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = error instanceof Error ? error.message : "Unable to load scan history.";
    historyList.appendChild(empty);
  } finally {
    refreshHistoryButton.disabled = false;
  }
}

async function scanTarget(
  target,
  useAi,
  mode,
  profile,
  authorizationConfirmedValue,
) {
  const payload = {
    target,
    ai: useAi,
    mode,
    authorization_confirmed: authorizationConfirmedValue,
  };

  if (mode === "authorized_active") {
    payload.active_profile = profile;
  }

  const response = await fetch("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  let body = null;
  try { body = await response.json(); } catch { body = null; }
  if (!response.ok) throw new Error(body?.detail || `Scan failed with HTTP ${response.status}.`);
  return body;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();
  configureDownloads(null);
  aiStatus.hidden = true;

  const target = targetInput.value.trim();
  const useAi = aiEnabled.checked;
  const mode = selectedScanMode();
  const profile = activeProfile.value;
  const authorization = authorizationConfirmed.checked;

  if (!target) {
    showError("Enter a public HTTP or HTTPS target URL.");
    targetInput.focus();
    return;
  }

  if (mode === "authorized_active" && !profile) {
    showError("Select an active local-lab profile.");
    activeProfile.focus();
    return;
  }

  if (mode === "authorized_active" && !authorization) {
    showError("Confirm explicit authorization before running an active scan.");
    authorizationConfirmed.focus();
    return;
  }

  setLoading(true, useAi, mode);
  try {
    const result = await scanTarget(
      target,
      useAi,
      mode,
      profile,
      authorization,
    );
    renderResults(result);
    await loadHistory();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Scan failed.");
  } finally {
    setLoading(false, useAi, mode);
  }
});

scanModeInputs.forEach((input) => {
  input.addEventListener("change", updateScanModeUi);
});

activeProfile.addEventListener("change", updateActiveProfileTarget);

refreshHistoryButton.addEventListener("click", loadHistory);

updateScanModeUi();
loadHistory();
