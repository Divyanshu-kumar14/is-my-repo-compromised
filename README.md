# 🛡️ Is My Repo Compromised

**A supply-chain IOC scanner with plain-English triage — not another generic vulnerability scanner.**

Paste a public GitHub repo URL. The tool detects root-level dependency manifests (`package.json`, `requirements.txt`), cross-references every dependency against a curated malicious-package indicator list **and** OSV.dev advisories, and returns a severity-sorted plain-English report with actionable fix diffs.

![Scan results](screenshot.png)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688.svg)](https://fastapi.tiangolo.com/)
[![Groq](https://img.shields.io/badge/LLM-Groq%20Llama%203.3%2070B-f55036.svg)](https://groq.com/)
[![Tests: 151 passing](https://img.shields.io/badge/tests-151%20passing-brightgreen.svg)](#testing)

---

## Table of contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Threat sources](#threat-sources)
- [The LLM's role — and its limits](#the-llms-role--and-its-limits)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Quick start](#quick-start)
- [API reference](#api-reference)
- [Frontend UX](#frontend-ux)
- [Design decisions](#design-decisions)
- [Testing](#testing)
- [License](#license)

---

## What it does

Every modern repo pulls in dozens of dependencies. Supply-chain attacks exploit that trust: a compromised maintainer account ships a malicious version of a popular package, and every downstream project that installs it is silently infected. This tool answers one question — **"is my repo running any of these?"** — in under a second per repo when cached.

Three checks run for every dependency:

1. **Exact-match against a curated list of known-malicious packages** (local, instant, offline — e.g. the Axios RAT dropper, LiteLLM credential harvester, Shai-Hulud campaigns, event-stream backdoor).
2. **Batch query against OSV.dev**, the open vulnerability database, for every remaining dependency (npm + PyPI).
3. **LLM triage** — confirmed hits only are rephrased into plain-English explanations with a recommended safe version, never invented claims.

The result is a verdict banner (`clean` or `issues found`), severity-sorted finding cards with fix diffs, and a ready-to-copy Markdown report.

---

## How it works

### System architecture

```mermaid
flowchart TD
    subgraph Browser["Browser — vanilla HTML/CSS/JS"]
        UI[Single-page UI<br/>5 states · staged scan progress]
    end

    subgraph FastAPI["FastAPI backend"]
        API[POST /api/scan]
        CACHE[(In-memory cache<br/>keyed by commit SHA)]
    end

    subgraph GitHub["GitHub"]
        REST[GitHub REST API<br/>repo info · contents]
        RAW[raw.githubusercontent.com<br/>manifest fetch]
    end

    subgraph Threat["Threat sources"]
        IOC[Curated IOC list<br/>data/known_malicious.json]
        OSV[OSV.dev<br/>querybatch + advisories]
        GROQ[Groq LLM<br/>Llama 3.3 70B]
    end

    UI -->|POST repo_url| API
    API --> CACHE
    API -->|authed calls| REST
    API -->|unmetered raw fetch| RAW
    API --> IOC
    API --> OSV
    API --> GROQ
    API -->|report JSON| UI
```

### Scan pipeline

```mermaid
flowchart LR
    A[Repo URL] --> B[Parse owner/repo]
    B --> C[Resolve default branch + commit SHA]
    C --> D{Cache hit?}
    D -->|Yes| E[Return cached report]
    D -->|No| F[List root files]
    F --> G[Fetch raw manifest]
    G --> H[Parse dependencies]
    H --> I[Check curated IOC list]
    I -->|unmatched deps only| J[Batch query OSV.dev]
    I --> K[Merge findings]
    J --> K
    K -->|findings| L[Groq LLM triage]
    K -->|clean| M[Build response]
    L --> M[Compute deterministic fix diffs]
    M --> N[Cache + return report]
```

### One scan, step by step

1. **Parse the URL** — strictly `https://github.com/owner/repo` (optional `.git` suffix / trailing slash accepted; other hosts, query strings, and deep paths rejected).
2. **Resolve the repo** — two authenticated GitHub REST calls fetch the default branch and the branch-tip **commit SHA**. The SHA is the cache key input: a commit is content-addressed state, so the cache stays valid until the branch actually moves.
3. **Check the cache** — the full report for `owner/repo @ commit` is looked up *immediately after the SHA resolves and before any OSV/Groq call*. A re-scan of an unchanged repo makes **zero upstream calls** and returns with `"cached": true`.
4. **List the root** — one authed `GET /repos/{o}/{r}/contents/` call lists top-level files; `package.json` is preferred when both supported manifests are present.
5. **Fetch the manifest** — the raw file is pulled from `raw.githubusercontent.com` (unauthenticated, not rate-limited) with a 2 MB guard.
6. **Parse dependencies** — `package.json` (npm) and `requirements.txt` (PyPI) become a typed dependency list. Lines without an exact version are **surfaced, never silently dropped** (`unpinned` array). Max 200 deps per manifest.
7. **Check the curated IOC list** — exact match on `(ecosystem, package, normalized version)` against `data/known_malicious.json`. Matches are **removed from the OSV batch** so a package is never double-reported for the same issue.
8. **Query OSV.dev** — remaining deps go in one `POST /v1/querybatch`; the returned advisory IDs are enriched via `GET /v1/vulns/{id}` fetched **in parallel**.
9. **Merge + sort** — IOC and OSV findings are deduped and sorted by severity (`critical → high → medium → low`).
10. **LLM triage (only if findings exist)** — a single Groq call explains the confirmed hits in plain English (see [below](#the-llms-role--and-its-limits)). A clean repo **skips the LLM entirely**.
11. **Compute fix diffs** — deterministic before/after manifest lines are built from the original manifest line + safe version. **The LLM never writes diffs.**
12. **Cache + respond** — the response is stored (keyed by SHA) and returned; GitHub rate-limit headers are attached as `rate_limit`.

### Sequence diagram

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as FastAPI
    participant G as GitHub API
    participant I as Curated IOC list
    participant O as OSV.dev
    participant L as Groq LLM

    B->>F: POST /api/scan {repo_url}
    F->>G: repo info (default branch, commit SHA)
    F->>F: cache lookup by commit SHA
    alt Cache hit
        F-->>B: cached report (zero upstream calls)
    else Cache miss
        F->>G: list root files
        F->>G: fetch raw manifest
        F->>I: exact-match all dependencies
        F->>O: batch query unmatched deps
        O-->>F: advisory IDs
        F->>O: fetch full advisories (parallel)
        F->>L: triage confirmed findings
        L-->>F: plain-English explanations
        F->>F: compute fix diffs · store cache
        F-->>B: completed report
    end
```

---

## Threat sources

| Source | What it catches | How |
|---|---|---|
| **Curated IOC list** (`data/known_malicious.json`, 15 entries) | Known supply-chain compromises: Axios RAT dropper (2026-03), LiteLLM credential harvester, Shai-Hulud campaigns, event-stream backdoor, and more — severities critical/high, npm + PyPI | Instant offline **exact match** on `(ecosystem, package, version)`; case-insensitive like the package registries themselves |
| **OSV.dev** | The full open advisory database — GHSA, MAL-, OSV advisories for npm and PyPI | `POST /v1/querybatch` for all unmatched deps, then per-advisory enrichment in parallel |
| **Severity derivation** | Consistent `critical/high/medium/low` labels from messy advisory data | GHSA `database_specific.severity` → locally computed **CVSS v3.1 base score** from the vector string → `MAL-*` IDs default to `high` → fallback `medium` |
| **Fixed versions** | The exact version that resolves each advisory | Parsed from OSV `affected[].ranges[].events[].fixed` — an advisory with no stated fix yields no fabricated one |

---

## The LLM's role — and its limits

The LLM is the *explainer*, never the *detector*. Confirmed matches only reach it, and the prompt hard-forbids invention:

- It **rephrases** confirmed IOC/OSV matches into plain English ("The malicious build exfiltrates secrets via plain-crypto-js") and prioritizes them.
- **Severity is taken from the input data verbatim** — the model can't re-grade findings.
- **Fix diffs are computed deterministically in the backend** (`app/fix_diff.py`), never hallucinated.
- **Hard fallbacks keep scans alive**: if Groq is unreachable, returns 5xx, or emits malformed JSON, the scan completes with structured data (campaign/OSV summary as the explanation) and the frontend stays none the wiser.
- Clean repos skip the LLM call entirely.

**Stack:** Groq API · `llama-3.3-70b-versatile` · single chat-completions call per scan · 30 s timeout.

---

## Tech stack

| Layer | Technology | Role |
|---|---|---|
| Runtime | Python 3.11+ (asyncio) | Everything async, single process |
| Web framework | **FastAPI** 0.141 | REST API, CORS, static frontend serving |
| HTTP | **httpx** 0.28 (async) | GitHub REST, raw fetches, OSV.dev, Groq — injectable transports for tests |
| Validation | **Pydantic** 2.13 | Request models |
| Server | **uvicorn** 0.52 | ASGI server |
| LLM | **Groq — Llama 3.3 70B Versatile** | Plain-English triage of confirmed hits |
| Data sources | **GitHub REST API** + `raw.githubusercontent.com`, **OSV.dev**, local curated JSON | Detection inputs |
| Cache | In-process dict (`app/cache.py`) | Content-addressed by commit SHA, no TTL, zero upstream calls on hit |
| Frontend | **Vanilla HTML/CSS/JS** — no frameworks | Dark security theme, 5 UI states, staged scan progress |
| Tests | **pytest** 9 + pytest-asyncio | 151 tests, all transports mocked |

---

## Project structure

```
is-my-repo-compromised/
├── app/                      # FastAPI backend
│   ├── main.py               # entrypoint, routes, pipeline orchestration
│   ├── github_client.py      # GitHub REST + raw fetch, rate-limit headers
│   ├── manifest_parser.py    # package.json / requirements.txt → typed deps
│   ├── ioc_check.py          # curated IOC matching, finding merge/sort
│   ├── osv_client.py         # OSV.dev batch query + advisory enrichment + CVSS
│   ├── llm_triage.py         # Groq triage with hard fallbacks
│   ├── fix_diff.py           # deterministic before/after manifest lines
│   ├── cache.py              # in-process cache keyed by commit SHA
│   ├── config.py             # fail-fast env validation
│   └── schemas.py            # Pydantic request models
├── data/
│   └── known_malicious.json  # curated IOC list (15 entries)
├── frontend/                 # single-page UI, served statically by FastAPI
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   ├── favicon.png
│   └── logo.png
├── tests/                    # 151 pytest tests
├── .env.example              # env template
└── requirements.txt
```

---

## Quick start

### Prerequisites

- Python 3.11+
- A GitHub personal access token (`public_repo` read scope)
- A Groq API key

### Setup

```bash
git clone https://github.com/Divyanshu-kumar14/is-my-repo-compromised.git
cd is-my-repo-compromised
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # fill in your keys
uvicorn app.main:app --reload   # or: --env-file .env
```

Open **http://localhost:8000** in your browser — the frontend is served by FastAPI itself, so no CORS setup needed.

### Environment variables

| Variable | Required | Description |
|---|---|---|
| `GITHUB_TOKEN` | Yes | GitHub PAT with `public_repo` read scope |
| `GROQ_API_KEY` | Yes | Groq API key for LLM triage |
| `CORS_ORIGIN` | No | Allowed CORS origin (defaults to `*` for dev) |

The app **refuses to start** if either required secret is missing — fail-fast, never half-configured.

---

## API reference

### `GET /health`

```json
{ "status": "ok" }
```

### `POST /api/scan`

**Request**

```json
{ "repo_url": "https://github.com/owner/repo" }
```

**Success response** (HTTP 200)

```json
{
  "status": "completed",
  "repo": "owner/repo",
  "manifest_found": "package.json",
  "cached": false,
  "overall": "issues_found",
  "findings": [
    {
      "package": "axios",
      "installed_version": "1.14.1",
      "source": "curated_ioc",
      "campaign": "2026-03 Axios RAT dropper (compromised maintainer account, plain-crypto-js exfiltration)",
      "severity": "critical",
      "explanation": "The malicious build exfiltrates secrets via plain-crypto-js.",
      "safe_version": "1.14.2",
      "fix_diff": {
        "manifest_line_before": "\"axios\": \"^1.14.1\"",
        "manifest_line_after": "\"axios\": \"^1.14.2\""
      }
    }
  ],
  "unpinned": ["celery", "boto3"],
  "osv_unavailable": false,
  "rate_limit": { "remaining": 4973, "limit": 5000, "resets_at": "2026-08-09T19:00:00Z" }
}
```

Clean repo: `"overall": "clean", "findings": []` — and the LLM is never called.

**Error responses** — every expected failure returns HTTP 200 with a machine-readable reason:

```json
{ "status": "error", "reason": "invalid_url" }
{ "status": "error", "reason": "repo_not_found" }
{ "status": "error", "reason": "no_manifest_found" }
{ "status": "error", "reason": "manifest_too_large" }
{ "status": "error", "reason": "rate_limited", "retry_after_seconds": 30 }
{ "status": "error", "reason": "github_api_error" }
{ "status": "error", "reason": "invalid_manifest" }
```

Errors also carry `rate_limit` when the GitHub client saw headers.

### `GET /api/badge/{owner}/{repo}`

Shields.io badge for a repo's security status: **clean** (green) / **N issues** (red if any high/critical, else yellow) / **scan failed** (grey). Returns a 302 redirect to the badge image.

---

## Frontend UX

The frontend is a dependency-free single page with five states: `idle → loading → clean | issues | error`.

- **Staged scan progress** — during a scan the spinner is replaced by five live stages (Resolving repo → Fetching manifest → Checking known compromises → Querying OSV → Generating report) so a demo audience can *watch* the pipeline work instead of staring at a spinner.
- **Verdict moment** — the clean/issues banner reveals with a glow pulse; finding cards carry 4 px severity-colored left borders (red/orange/yellow/blue) for instant visual hierarchy.
- **Rate-limit awareness** — "GitHub API calls remaining: 4973 / 5000" appears in the footer from the backend's `rate_limit` data (warns as it gets low).
- **Recent scans** — kept in `localStorage` (max 10), with an empty-state hint, one-click re-scan, and clear-history.
- **Copy full report** — one button exports every finding as a Markdown report (with `diff` blocks) for pasting into issues/PRs.
- **Badge snippets** — copy-ready Markdown/HTML badge embeds after every scan.
- **Keyboard shortcut** — `Ctrl/⌘+Enter` triggers the scan from the input.
- **Accessibility** — all findings rendered via `textContent` (LLM/OSV text never becomes HTML), `aria-live` regions, focus states, and `prefers-reduced-motion` support.

---

## Design decisions

- **HTTP 200 + `status` field for errors.** Every expected failure is a first-class JSON payload, never a raw exception escaping to the client. The frontend maps `reason` → human message.
- **Cache before upstream calls.** The cache check sits immediately after commit-SHA resolution, so re-scans are free; the entry is content-addressed, so it can never serve stale results for a moved branch.
- **No double-reporting.** IOC hits are excluded from the OSV batch; merge dedupes on `(package, version, source, advisory)`.
- **Graceful degradation.** OSV.dev down? The scan still completes with curated IOC results and `"osv_unavailable": true`. Groq down? Explanations fall back to the campaign summary. A repo is never left unscanned because one upstream service hiccuped.
- **Unpinned dependencies are surfaced, not dropped.** A `requirements.txt` line without an exact version can't be advisory-checked — it's reported in `unpinned` so the user knows the gap exists.
- **Fail-fast configuration.** Missing `GITHUB_TOKEN` or `GROQ_API_KEY` aborts startup — a scanner without credentials can't produce a real report.

---

## Testing

```bash
pytest          # 151 tests, ~1 s
```

All upstream services (GitHub, OSV.dev, Groq) are mocked via injectable httpx transports. The matrix covers:

- Full success: curated IOC hit + Groq triage + deterministic `fix_diff`
- Clean repo: findings empty, **Groq never called**
- Cache hit: second scan makes zero OSV/Groq calls
- Every error reason: `invalid_url`, `repo_not_found`, `rate_limited`, `github_api_error`, `no_manifest_found`, `invalid_manifest`, `manifest_too_large`
- OSV degradation — `osv_unavailable: true` with IOC findings still returned
- LLM failure modes — malformed JSON fallback, 5xx fallback, fenced-JSON parsing
- `safe_version` "Not Provided" → field omitted, no `fix_diff` fabricated
- OSV findings with `fix_diff` (e.g. `mistralai` via GHSA advisory)
- `requirements.txt` unpinned surfacing; `package.json` preferred when both exist

Configuration (`pytest.ini`): `asyncio_mode = auto`, `testpaths = tests`, `pythonpath = .`.

---

## License

MIT
