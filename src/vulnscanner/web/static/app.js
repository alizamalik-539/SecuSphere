const form = document.querySelector("#scan-form");
const targetInput = document.querySelector("#target");
const scanButton = document.querySelector("#scan-button");
const loadingPanel = document.querySelector("#loading-panel");
const errorPanel = document.querySelector("#error-panel");
const resultsPanel = document.querySelector("#results");
const findingsList = document.querySelector("#findings-list");
const downloadHtml = document.querySelector("#download-html");
const downloadJson = document.querySelector("#download-json");

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  scanButton.classList.toggle("loading", isLoading);
  loadingPanel.hidden = !isLoading;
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
  if (value === null || value === undefined || value === "") {
    return fallback;
  }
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
  meta.appendChild(
    createChip(
      text(finding.risk_label, "Informational"),
      riskClass(finding.risk_label),
    ),
  );
  meta.appendChild(
    createChip(`Score ${text(finding.risk_score, "-")}`),
  );
  meta.appendChild(
    createChip(text(finding.confidence, "Unknown")),
  );

  if (finding.category) {
    meta.appendChild(createChip(finding.category));
  }

  if (finding.cwe) {
    meta.appendChild(createChip(finding.cwe));
  }

  headingWrap.appendChild(meta);
  top.appendChild(headingWrap);
  article.appendChild(top);

  const details = document.createElement("div");
  details.className = "finding-details";

  const evidence = document.createElement("div");
  const evidenceTitle = document.createElement("strong");
  evidenceTitle.textContent = "Evidence";
  const evidenceText = document.createElement("p");
  evidenceText.textContent = text(finding.evidence, "No evidence provided.");
  evidence.append(evidenceTitle, evidenceText);

  const remediation = document.createElement("div");
  const remediationTitle = document.createElement("strong");
  remediationTitle.textContent = "Remediation";
  const remediationText = document.createElement("p");
  remediationText.textContent = text(
    finding.remediation,
    "No remediation provided.",
  );
  remediation.append(remediationTitle, remediationText);

  details.append(evidence, remediation);
  article.appendChild(details);

  return article;
}

function configureDownloads(downloads) {
  const htmlUrl = downloads?.html;
  const jsonUrl = downloads?.json;

  if (htmlUrl) {
    downloadHtml.href = htmlUrl;
    downloadHtml.hidden = false;
  } else {
    downloadHtml.removeAttribute("href");
    downloadHtml.hidden = true;
  }

  if (jsonUrl) {
    downloadJson.href = jsonUrl;
    downloadJson.hidden = false;
  } else {
    downloadJson.removeAttribute("href");
    downloadJson.hidden = true;
  }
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
  setText(
    "#count-informational",
    data.summary?.Informational ?? 0,
    "0",
  );

  setText("#recon-hostname", data.recon?.hostname);
  setText("#recon-scheme", data.recon?.scheme);
  setText("#recon-title", data.recon?.page_title);
  setText("#recon-links", data.recon?.links_found ?? 0, "0");
  setText("#recon-forms", data.recon?.forms_found ?? 0, "0");
  setText("#recon-url", data.recon?.final_url);

  configureDownloads(data.downloads);

  const findings = Array.isArray(data.findings) ? data.findings : [];
  setText(
    "#finding-count-label",
    `${findings.length} ${findings.length === 1 ? "finding" : "findings"}`,
  );

  findingsList.replaceChildren();

  if (!findings.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No findings were returned for this passive scan.";
    findingsList.appendChild(empty);
  } else {
    findings.forEach((finding) => {
      findingsList.appendChild(renderFinding(finding));
    });
  }

  resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function scanTarget(target) {
  const response = await fetch("/api/scans", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ target }),
  });

  let body = null;

  try {
    body = await response.json();
  } catch {
    body = null;
  }

  if (!response.ok) {
    throw new Error(
      body?.detail || `Scan failed with HTTP ${response.status}.`,
    );
  }

  return body;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();
  configureDownloads(null);

  const target = targetInput.value.trim();

  if (!target) {
    showError("Enter a public HTTP or HTTPS target URL.");
    targetInput.focus();
    return;
  }

  setLoading(true);

  try {
    const result = await scanTarget(target);
    renderResults(result);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Scan failed.");
  } finally {
    setLoading(false);
  }
});
