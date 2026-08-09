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
  copyButton.addEventListener("click", () => copyLine(copyButton, diff.manifest_line_after));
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
      ...findings.map((finding) => createFindingCard(finding))
    );
  }

  const notes = buildMetaNote(data);
  metaNote.hidden = notes.length === 0;
  metaNote.textContent = notes.join(" ");
}

/* ---------- Copy to clipboard ---------- */

async function copyLine(copyButton, text) {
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
  if (liveRegion) {
    liveRegion.textContent = copied
      ? "Fixed line copied to clipboard."
      : "Copy failed — select the line manually.";
  }
  window.setTimeout(() => {
    copyButton.textContent = previous;
  }, 1500);
}

/* ---------- Error rendering ---------- */

function showError(data) {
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

  if (!response.ok) {
    showError({ reason: "http_" + response.status });
    return;
  }

  if (data.status === "error") {
    showError(data);
    return;
  }

  if (data.status === "completed") {
    renderResults(data);
    setState(data.overall === "clean" ? STATE.CLEAN : STATE.ISSUES);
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

/* ---------- Wire up ---------- */

input.addEventListener("input", () => {
  button.disabled = input.value.trim() === "";
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const repoUrl = input.value.trim();
  if (repoUrl !== "" && !button.disabled) {
    runScan(repoUrl);
  }
});

setState(STATE.IDLE);
