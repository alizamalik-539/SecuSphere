const form = document.querySelector("#scan-form");
const targetInput = document.querySelector("#target");
const aiEnabled = document.querySelector("#ai-enabled");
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

function setLoading(isLoading, useAi = false) {
  scanButton.disabled = isLoading;
  scanButton.classList.toggle("loading", isLoading);
  loadingPanel.hidden = !isLoading;

  if (isLoading) {
    loadingTitle.textContent = useAi ? "Scanning and analyzing..." : "Scanning target...";
    loadingText.textContent = useAi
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
    empty.textContent = "No findings were returned for this passive scan.";
    findingsList.appendChild(empty);
  } else {
    findings.forEach((finding) => findingsList.appendChild(renderFinding(finding)));
  }

  resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function scanTarget(target, useAi) {
  const response = await fetch("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, ai: useAi }),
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
  if (!target) {
    showError("Enter a public HTTP or HTTPS target URL.");
    targetInput.focus();
    return;
  }

  setLoading(true, useAi);
  try {
    const result = await scanTarget(target, useAi);
    renderResults(result);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Scan failed.");
  } finally {
    setLoading(false, useAi);
  }
});
