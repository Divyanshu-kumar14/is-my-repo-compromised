/* Is My Repo Compromised — single-page frontend.
   State machine: idle | loading | clean | issues | error.
   All data-derived content is rendered with textContent (never innerHTML)
   because finding text originates from an LLM and OSV records. */

"use strict";

const API_URL = (window.API_BASE || "") + "/api/scan";

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

/* ---------- Elements ---------- */

const form = document.getElementById("scan-form");
const input = document.getElementById("repo-url");
const button = document.getElementById("scan-button");
const statusRegion = document.getElementById("status-region");
const statusText = document.getElementById("status-text");
const errorRegion = document.getElementById("error-region");
const results = document.getElementById("results");
const resultsHeading = document.getElementById("results-heading");
const metaNote = document.getElementById("meta-note");
const findingsList = document.getElementById("findings-list");
const liveRegion = document.getElementById("copy-live");
const badgeSection = document.getElementById("badge-section");
const badgeImage = document.getElementById("badge-image");
const badgeMarkdown = document.getElementById("badge-markdown");
const badgeHtml = document.getElementById("badge-html");
const copyMarkdownButton = document.getElementById("copy-markdown");
const copyHtmlButton = document.getElementById("copy-html");
const historySection = document.getElementById("history");
const historyList = document.getElementById("history-list");
const clearHistoryButton = document.getElementById("clear-history");
const stageList = document.getElementById("stage-list");
const rateLimitEl = document.getElementById("rate-limit");
const copyReportButton = document.getElementById("copy-report");
const historyEmpty = document.getElementById("history-empty");

let lastReportData = null;

/* ---------- Error reason -> user message ---------- */

const REASON_MESSAGES = {
  invalid_url:
    "That doesn't look like a GitHub repo URL. Use the form https://github.com/owner/repo",
  repo_not_found: "Repository not found. Check the owner and repo name.",
  no_manifest_found:
    "No package.json or requirements.txt found at the repository root.",
  manifest_too_large: "The manifest is too large to scan.",
  rate_limited: "GitHub rate limit hit — try again in a moment.",
  invalid_manifest: "The manifest could not be parsed.",
  github_api_error: "GitHub API error — try again in a moment.",
};

const GENERIC_MESSAGE =
  "Something went wrong. If the problem persists, try again in a moment.";

/* ---------- State machine ---------- */

const STATE = {
  IDLE: "idle",
  LOADING: "loading",
  CLEAN: "clean",
  ISSUES: "issues",
  ERROR: "error",
};

function setState(state) {
  const loading = state === STATE.LOADING;

  input.disabled = loading;
  button.disabled = loading || input.value.trim() === "";
  statusRegion.hidden = !loading;
  errorRegion.hidden = state !== STATE.ERROR;
  results.hidden = state !== STATE.CLEAN && state !== STATE.ISSUES;
  copyReportButton.hidden = state !== STATE.CLEAN && state !== STATE.ISSUES;
}

/* ---------- Multi-step scan progress ---------- */

const SCAN_STAGES = [
  "Resolving repository…",
  "Fetching manifest…",
  "Checking known compromises…",
  "Querying OSV advisories…",
  "Generating report…",
];

let stageTimer = null;
let activeStage = -1;

function renderStageList() {
  stageList.replaceChildren(
    ...SCAN_STAGES.map((label, index) => {
      const item = document.createElement("li");
      item.className = "stage-item";
      const marker = document.createElement("span");
      marker.className = "stage-marker";
      marker.textContent = String(index + 1);
      const text = document.createElement("span");
      text.textContent = label;
      item.append(marker, text);
      return item;
    })
  );
}

function startStageProgress() {
  stopStageProgress(false);
  renderStageList();
  activeStage = -1;
  stageTimer = window.setInterval(() => {
    if (activeStage < SCAN_STAGES.length - 1) {
      activeStage += 1;
      const items = stageList.querySelectorAll(".stage-item");
      items.forEach((item, index) => {
        item.classList.toggle("stage-item--done", index < activeStage);
        item.classList.toggle("stage-item--active", index === activeStage);
      });
      statusText.textContent = SCAN_STAGES[activeStage];
    }
  }, 750);
}

function stopStageProgress(allDone) {
  if (stageTimer !== null) {
    window.clearInterval(stageTimer);
    stageTimer = null;
  }
  if (allDone) {
    stageList.querySelectorAll(".stage-item").forEach((item) => {
      item.classList.remove("stage-item--active");
      item.classList.add("stage-item--done");
    });
  }
}

function renderRateLimit(data) {
  const rl = data && data.rate_limit;
  if (!rl || typeof rl.remaining !== "number") {
    rateLimitEl.hidden = true;
    return;
  }
  const remaining = rl.remaining;
  const limit = rl.limit;
  const ratio =
    typeof limit === "number" && limit > 0 ? remaining / limit : 1;
  rateLimitEl.classList.toggle("rate-limit--critical", ratio <= 0.05);
  rateLimitEl.classList.toggle(
    "rate-limit--low",
    ratio > 0.05 && ratio <= 0.15
  );
  rateLimitEl.textContent =
    "GitHub API calls remaining: " +
    remaining +
    (typeof limit === "number" ? " / " + limit : "");
  rateLimitEl.hidden = false;
}

/* ---------- Result rendering ---------- */

function buildMetaNote(data) {
  const notes = [];
  if (data.cached) {
    notes.push("Served from cache — this repo was scanned before and hasn't changed.");
  }
  if (data.osv_unavailable) {
    notes.push("OSV.dev was unreachable, so results cover the curated list only.");
  }
  if (Array.isArray(data.unpinned) && data.unpinned.length > 0) {
    notes.push(
      "Unpinned dependencies were not checked against advisories: " +
        data.unpinned.join(", ") +
        "."
    );
  }
  return notes;
}

function createBadge(severity) {
  const badge = document.createElement("span");
  badge.className = "badge severity-" + severity;
  badge.textContent = severity;
  return badge;
}

function createDiffBlock(finding) {
  const diff = finding.fix_diff;
  if (!diff) {
    return null;
  }

  const container = document.createElement("div");
  container.className = "diff";

  const before = document.createElement("div");
  before.className = "diff-line diff-before";
  before.append(
    createLabel("before"),
    createCode(diff.manifest_line_before)
  );

  const after = document.createElement("div");
  after.className = "diff-line diff-after";
  after.append(
    createLabel("after"),
    createCode(diff.manifest_line_after)
  );

  const copyRow = document.createElement("div");
  copyRow.className = "diff-copy-row";
  const copyButton = document.createElement("button");
  copyButton.type = "button";
  copyButton.className = "copy-btn";
  copyButton.textContent = "Copy fixed line";
  copyButton.setAttribute(
    "aria-label",
    "Copy fixed manifest line for " + finding.package
  );
  copyButton.addEventListener("click", () =>
    copyLine(copyButton, diff.manifest_line_after, "Fixed line copied to clipboard.")
  );
  copyRow.append(copyButton);

  container.append(before, after, copyRow);
  return container;
}

function createLabel(text) {
  const label = document.createElement("span");
  label.className = "diff-label";
  label.textContent = text;
  return label;
}

function createCode(text) {
  const code = document.createElement("code");
  code.textContent = text;
  return code;
}

function createFindingCard(finding) {
  const item = document.createElement("li");
  item.className = "finding";

  const header = document.createElement("header");
  header.className = "finding-header";
  const name = document.createElement("h3");
  name.className = "finding-package";
  name.textContent = finding.package;
  header.append(name, createBadge(finding.severity || "low"));
  item.append(header);

  if (finding.advisory_id) {
    const link = document.createElement("a");
    link.className = "advisory-id";
    link.href =
      "https://osv.dev/vulnerability/" +
      encodeURIComponent(finding.advisory_id);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = finding.advisory_id;
    item.append(link);
  }

  const explanation = document.createElement("p");
  explanation.className = "finding-explain";
  explanation.textContent = finding.explanation || "";

  const versions = document.createElement("dl");
  versions.className = "finding-versions";
  versions.append(
    createTerm("Installed"),
    createDetail(finding.installed_version)
  );
  if (finding.safe_version) {
    versions.append(
      createTerm("Safe version"),
      createDetail(finding.safe_version)
    );
  }

  const diff = createDiffBlock(finding);
  item.append(explanation, versions);
  if (diff) {
    item.append(diff);
  }
  return item;
}

function createTerm(text) {
  const dt = document.createElement("dt");
  dt.textContent = text;
  return dt;
}

function createDetail(text) {
  const dd = document.createElement("dd");
  dd.textContent = text;
  return dd;
}

function renderResults(data) {
  const findings = [...data.findings].sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 4) - (SEVERITY_RANK[b.severity] ?? 4)
  );

  resultsHeading.hidden = false;
  copyReportButton.hidden = false;

  if (findings.length === 0) {
    resultsHeading.className = "banner banner-clean";
    resultsHeading.textContent = "✓ No known issues — " + data.repo + " is clean.";
    findingsList.replaceChildren();
  } else {
    resultsHeading.className = "banner banner-issues";
    const label = findings.length === 1 ? "issue" : "issues";
    resultsHeading.textContent =
      "Found " + findings.length + " " + label + " in " + data.repo;
    findingsList.replaceChildren(
      ...findings.map((finding, index) => {
        const card = createFindingCard(finding);
        card.classList.add("finding-enter");
        card.classList.add("finding-" + (finding.severity || "low"));
        card.style.animationDelay = index * 80 + "ms";
        return card;
      })
    );
  }

  const notes = buildMetaNote(data);
  metaNote.hidden = notes.length === 0;
  metaNote.textContent = notes.join(" ");
}

function renderBadgeSection(data) {
  const base = window.API_BASE || location.origin;
  const url = base + "/api/badge/" + data.repo;
  badgeImage.src = url;
  badgeImage.alt = "Security status badge for " + data.repo;
  badgeMarkdown.textContent = "![Security Status](" + url + ")";
  badgeHtml.textContent =
    '<img src="' + url + '" alt="Security Status">';
  badgeSection.hidden = false;
}



/* ---------- Copy to clipboard ---------- */

async function copyLine(copyButton, text, announcement) {
  let copied = false;
  try {
    await navigator.clipboard.writeText(text);
    copied = true;
  } catch {
    // Clipboard API unavailable (e.g. insecure context) — fall back to
    // a temporary textarea + execCommand.
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "absolute";
    textarea.style.left = "-9999px";
    document.body.append(textarea);
    textarea.select();
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    textarea.remove();
  }

  const previous = copyButton.textContent;
  copyButton.textContent = copied ? "Copied" : "Copy failed";
  copyButton.classList.toggle("copy-btn-success", copied);
  if (liveRegion) {
    liveRegion.textContent = copied
      ? announcement || "Copied to clipboard."
      : "Copy failed — select the text manually.";
  }
  window.setTimeout(() => {
    copyButton.textContent = previous;
    copyButton.classList.remove("copy-btn-success");
  }, 1500);
}

function buildReportMarkdown(data) {
  const findings = Array.isArray(data.findings) ? data.findings : [];
  const lines = [];
  lines.push("# Security scan report — " + data.repo);
  lines.push("");
  lines.push(
    "- **Verdict:** " +
      (data.overall === "clean"
        ? "Clean"
        : "Issues found (" + findings.length + ")")
  );
  if (data.manifest_found) {
    lines.push("- **Manifest:** " + data.manifest_found);
  }
  if (data.cached) {
    lines.push("- **Cached:** yes (repo unchanged since last scan)");
  }
  if (data.osv_unavailable) {
    lines.push(
      "- **Note:** OSV.dev was unreachable; results cover the curated list only."
    );
  }
  if (Array.isArray(data.unpinned) && data.unpinned.length > 0) {
    lines.push(
      "- **Unpinned (not advisory-checked):** " + data.unpinned.join(", ")
    );
  }
  lines.push("");
  if (findings.length === 0) {
    lines.push("No known issues found.");
  } else {
    findings.forEach((finding, index) => {
      lines.push(
        "## " +
          (index + 1) +
          ". " +
          finding.package +
          " (" +
          (finding.severity || "unknown") +
          ")"
      );
      lines.push("");
      if (finding.advisory_id) {
        lines.push(
          "- Advisory: [" +
            finding.advisory_id +
            "](https://osv.dev/vulnerability/" +
            encodeURIComponent(finding.advisory_id) +
            ")"
        );
      }
      lines.push("- Installed: " + (finding.installed_version || "unknown"));
      if (finding.safe_version) {
        lines.push("- Safe version: " + finding.safe_version);
      }
      if (finding.campaign) {
        lines.push("- Campaign: " + finding.campaign);
      }
      if (finding.explanation) {
        lines.push("- " + finding.explanation);
      }
      const fix = finding.fix_diff;
      if (fix && fix.manifest_line_before !== undefined) {
        lines.push("");
        lines.push("```diff");
        lines.push("- " + fix.manifest_line_before);
        lines.push("+ " + fix.manifest_line_after);
        lines.push("```");
      }
      lines.push("");
    });
  }
  return lines.join("\n");
}

/* ---------- Error rendering ---------- */

function showError(data) {
  stopStageProgress(false);
  const reason = data && data.reason;
  let message = REASON_MESSAGES[reason] || GENERIC_MESSAGE;

  if (reason === "rate_limited" && data.retry_after_seconds) {
    message =
      "GitHub rate limit hit — try again in " + data.retry_after_seconds + " seconds.";
  }

  errorRegion.textContent = message;
  setState(STATE.ERROR);
  input.focus();
}

/* ---------- Scan ---------- */

async function runScan(repoUrl) {
  setState(STATE.LOADING);
  startStageProgress();

  let response;
  try {
    response = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo_url: repoUrl }),
    });
  } catch {
    errorRegion.textContent =
      "Could not reach the scanner. Is the backend running?";
    setState(STATE.ERROR);
    rateLimitEl.hidden = true;
    stopStageProgress(false);
    input.focus();
    input.focus();
    return;
  }

  let data;
  try {
    data = await response.json();
  } catch {
    showError({ reason: "bad_response" });
    return;
  }

  renderRateLimit(data);
  if (!response.ok) {
    showError({ reason: "http_" + response.status });
    return;
  }

  if (data.status === "error") {
    showError(data);
    return;
  }

  if (data.status === "completed") {
    stopStageProgress(true);
    lastReportData = data;
    renderResults(data);
    saveHistory(data);
    renderBadgeSection(data);
    setState(data.overall === "clean" ? STATE.CLEAN : STATE.ISSUES);
    
    setTimeout(() => {
      const y = results.getBoundingClientRect().top + window.scrollY - 30;
      window.scrollTo({ top: y, behavior: "smooth" });
    }, 150);

    if (liveRegion) {
      liveRegion.textContent =
        data.overall === "clean"
          ? "Scan complete. No known issues found."
          : "Scan complete. Issues found in dependencies.";
    }
    return;
  }

  showError({ reason: "unknown" });
}

/* ---------- Demo examples & recent scans ---------- */

const HISTORY_KEY = "imrc_history";
const HISTORY_MAX = 10;

function startScan(repoUrl) {
  if (input.disabled) {
    return; // a scan is already running
  }
  input.value = repoUrl;
  button.disabled = false;
  form.requestSubmit();
}

function readHistory() {
  try {
    const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return null; // localStorage unavailable — degrade silently
  }
}

function writeHistory(entries) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(entries));
    return true;
  } catch {
    return false;
  }
}

function saveHistory(data) {
  const entries = readHistory();
  if (entries === null) {
    return;
  }
  const entry = {
    repo: data.repo,
    url: "https://github.com/" + data.repo,
    overall: data.overall,
    findingCount: Array.isArray(data.findings) ? data.findings.length : 0,
    scannedAt: new Date().toISOString(),
  };
  const rest = entries.filter((item) => !item || item.repo !== entry.repo);
  rest.unshift(entry);
  if (writeHistory(rest.slice(0, HISTORY_MAX))) {
    renderHistory();
  }
}

function relativeTime(iso) {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (seconds < 60) {
    return "just now";
  }
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) {
    return minutes + " min ago";
  }
  const hours = Math.round(minutes / 60);
  if (hours < 24) {
    return hours + " hr ago";
  }
  const days = Math.round(hours / 24);
  return days + " day" + (days === 1 ? "" : "s") + " ago";
}

function createHistoryEntry(entry) {
  const row = document.createElement("button");
  row.type = "button";
  row.className = "history-entry";
  row.addEventListener("click", () => startScan(entry.url));

  const name = document.createElement("code");
  name.textContent = entry.repo || "";

  const status = document.createElement("span");
  const count = Number(entry.findingCount) || 0;
  if (entry.overall === "clean") {
    status.className = "history-status history-status--clean";
    status.textContent = "Clean";
  } else {
    status.className = "history-status history-status--issues";
    status.textContent = count + " issue" + (count === 1 ? "" : "s");
  }

  const time = document.createElement("span");
  time.className = "history-time";
  time.textContent = relativeTime(entry.scannedAt);

  row.append(name, status, time);
  return row;
}

function renderHistory() {
  const entries = readHistory();
  if (entries === null || entries.length === 0) {
    historySection.hidden = false;
    historyList.replaceChildren();
    historyEmpty.hidden = false;
    clearHistoryButton.hidden = true;
    return;
  }
  historyEmpty.hidden = true;
  clearHistoryButton.hidden = false;
  historyList.replaceChildren(...entries.map(createHistoryEntry));
  historySection.hidden = false;
}


/* ---------- Wire up ---------- */

input.addEventListener("input", () => {
  button.disabled = input.value.trim() === "";
});

input.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    if (!button.disabled) {
      form.requestSubmit();
    }
  }
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const repoUrl = input.value.trim();
  if (repoUrl !== "" && !button.disabled) {
    runScan(repoUrl);
  }
});

copyMarkdownButton.addEventListener("click", () =>
  copyLine(
    copyMarkdownButton,
    badgeMarkdown.textContent,
    "Badge Markdown snippet copied to clipboard."
  )
);
copyHtmlButton.addEventListener("click", () =>
  copyLine(
    copyHtmlButton,
    badgeHtml.textContent,
    "Badge HTML snippet copied to clipboard."
  )
);
copyHtmlButton.addEventListener("click", () =>
  copyLine(
    copyHtmlButton,
    badgeHtml.textContent,
    "Badge HTML snippet copied to clipboard."
  )
);

copyReportButton.addEventListener("click", () => {
  if (lastReportData !== null) {
    copyLine(
      copyReportButton,
      buildReportMarkdown(lastReportData),
      "Full report copied to clipboard."
    );
  }
});

document.querySelectorAll(".example-btn").forEach((exampleButton) => {
  exampleButton.addEventListener("click", () =>
    startScan(exampleButton.dataset.repoUrl)
  );
});

clearHistoryButton.addEventListener("click", () => {
  if (writeHistory([])) {
    renderHistory();
  }
});

renderHistory();

setState(STATE.IDLE);
