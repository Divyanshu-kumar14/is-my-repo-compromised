# Implementation Plan: Is My Repo Compromised

## Overview

Supply-chain IOC scanner: given a GitHub repo URL, detect root-level dependency manifests, cross-reference dependencies against a curated malicious-package IOC list (local) + OSV.dev, then have a single Groq LLM call explain/prioritize **confirmed hits only**. FastAPI + httpx async backend, in-memory dict cache, vanilla single-page frontend. No accounts, no DB, no write access anywhere.

## Scope boundaries (from PRD — do not build)

- No monorepo / subdirectory manifest recursion — root only
- No private repo support
- No auth, accounts, scan history
- **No real GitHub PR creation** — no forking, no write-scope OAuth, no commits. `fix_diff` in the response is the entire "fix" deliverable
- No lockfile parsing (package-lock.json, poetry.lock) — manifests only
- No manifest types beyond `package.json` and `requirements.txt` for v1

## Proposed file tree

```
is-my-repo-compromised/
├── implementation.md
├── PRD.md
├── README.md
├── LICENSE
├── .gitignore                  # add: .env, __pycache__/, venv/, .venv/
├── requirements.txt            # fastapi, uvicorn[standard], httpx, pydantic
├── .env.example                # GITHUB_TOKEN=, GROQ_API_KEY= (names only, no values)
├── app/
│   ├── __init__.py
│   ├── main.py                 # FastAPI app, CORS, POST /api/scan route
│   ├── config.py               # env loading + fail-fast validation
│   ├── schemas.py              # pydantic request/response models
│   ├── github_client.py        # URL parse, repo meta, contents listing, raw fetch
│   ├── manifest_parser.py      # package.json + requirements.txt → dep list
│   ├── ioc_check.py            # curated IOC matching
│   ├── osv_client.py           # OSV.dev querybatch client
│   ├── llm_triage.py           # Groq call + defensive JSON parse
│   ├── fix_diff.py             # deterministic manifest line substitution
│   └── cache.py                # in-memory dict cache (sha256 key, no TTL)
├── data/
│   └── known_malicious.json    # 10-15 curated IOC entries
├── frontend/
│   ├── index.html              # single page, no routing
│   ├── style.css               # minimal CSS only
│   └── app.js                  # fetch state machine
└── tests/
    ├── test_manifest_parser.py
    ├── test_github_client.py
    ├── test_ioc_check.py
    ├── test_fix_diff.py
    ├── test_api.py             # httpx AsyncClient against app
    └── fixtures/               # sample manifests + mocked API responses
```

---

## Phase 1 — Project scaffold & config

**Goal:** Runnable FastAPI skeleton that refuses to start without required secrets.

**Files:** `requirements.txt`, `.gitignore` (extend), `.env.example`, `app/__init__.py`, `app/config.py`, `app/main.py` (stub with `/health`), `frontend/` empty dir placeholder.

**Steps:**
1. `python3 -m venv .venv && source .venv/bin/activate && pip install fastapi "uvicorn[standard]" httpx pydantic`
2. Freeze top-level deps into `requirements.txt` (plain `pip freeze > requirements.txt` is fine for a hackathon, or hand-pin).
3. `app/config.py`: read `GITHUB_TOKEN` and `GROQ_API_KEY` from environment. On startup, if either is missing/empty → raise and exit with a clear message (`raise RuntimeError("GITHUB_TOKEN and GROQ_API_KEY must be set")`). Use plain `os.environ` — no pydantic-settings needed.
4. `app/main.py`: create `FastAPI()` app, include CORS middleware (allow origin from `CORS_ORIGIN` env or `*` for dev), define `GET /health` → `{"status": "ok"}`. Run with `uvicorn app.main:app --reload`.
5. `.env.example` with key names only. Extend `.gitignore` with `.env`, `__pycache__/`, `.venv/`, `venv/`.

**Definition of done:**
- `uvicorn app.main:app` starts with env vars set; exits fast with a clear error when a var is missing.
- `curl localhost:8000/health` → `{"status":"ok"}`.
- No secrets committed (verify `git status` clean of `.env`).

**Dependencies:** none — everything builds on this.

---

## Phase 2 — GitHub data layer

**Goal:** Turn a repo URL into `owner/repo`, default branch, and raw manifest content — with all PRD error reasons mapped.

**Files:** `app/schemas.py` (request/error models), `app/github_client.py`.

**Steps:**
1. `app/schemas.py`: pydantic models — `ScanRequest { repo_url: str }`; error payload `{ status: "error", reason: str, retry_after_seconds?: int }`.
2. **URL parsing** (pure function, no network): accept only `https://github.com/{owner}/{repo}` (allow trailing `/` and optional `.git`). Anything else (non-github.com host, missing segments, query/hash weirdness) → `invalid_url`. Reject path with more than 2 segments (e.g. `/owner/repo/tree/main`) → `invalid_url`.
3. **Repo metadata**: `GET https://api.github.com/repos/{owner}/{repo}` with `Authorization: Bearer {GITHUB_TOKEN}` → extract `default_branch`. Handle:
   - 404 → `repo_not_found`
   - 403/429 (rate limited) → `rate_limited` with `retry_after_seconds` from `Retry-After` header if present, else 60
   - Other 4xx/5xx → `error` with reason `github_api_error` (retryable message in report)
4. **Contents listing**: `GET https://api.github.com/repos/{owner}/{repo}/contents/?ref={default_branch}` → scan top-level entries only for `package.json` / `requirements.txt`. Neither → `no_manifest_found`. Both → prefer `package.json` (note the choice in response `manifest_found`). Same error handling as step 3.
5. **Raw fetch**: `GET https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{filename}` — no auth. Guard size: if content > ~2 MB → `manifest_too_large`.
6. **Commit SHA resolution**: `GET https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}` (or read `sha` from the metadata response headers `ETag`) → resolved commit SHA, needed later for the cache key. Note: PRD puts cache check "immediately after resolving commit SHA" — see Phase 5; but resolving the SHA happens here, so expose `get_commit_sha(owner, repo, branch)` from this module.

**Function hints:** `parse_github_url(url) -> tuple[str, str] | None`, `get_repo_info(owner, repo) -> RepoInfo` (dataclass: default_branch, commit_sha), `list_root_files(owner, repo, branch) -> list[str]`, `fetch_raw(owner, repo, branch, filename) -> str`.

**Definition of done:**
- Unit tests for URL parsing (valid, invalid host, too many segments, trailing slash, `.git`).
- Manual curl tests against GitHub API with real token produce correct error reasons for: nonexistent repo, repo without root manifest.
- All errors propagate as structured reasons (no raw exceptions leaking to HTTP layer — see Phase 5 for the 200-with-status wrapper).

**Dependencies:** Phase 1.

---

## Phase 3 — Manifest parsing

**Goal:** Convert raw manifest text into a normalized dependency list (name, version, ecosystem, manifest line) with the 200-dep cap.

**Files:** `app/manifest_parser.py`, `tests/test_manifest_parser.py`, `tests/fixtures/`.

**Steps:**
1. Dispatch by `manifest_found` value:
   - **package.json** → `dependencies` + `devDependencies`; ecosystem `npm`; keep the original manifest line string per dep (needed later for `fix_diff`).
   - **requirements.txt** → lines matching `name==version` or `name>=version`; ecosystem `pypi`; skip comments (`#`) and blank lines; **unpinned lines** (bare `name` or range like `name~=1.0`) are skipped from matching but collected into `unpinned_notes` and surfaced in the report (`"unpinned": ["flask", ...]`) — never dropped silently.
2. **Version normalization**: strip prefixes `^`, `~`, `>=`, `>`, `==` from versions. Keep exact string for the `fix_diff` substitution. Store `raw_version` + `normalized_version` per dep.
3. **Cap**: if total deps (both sections combined) > 200 → `manifest_too_large`. Count before OSV/Groq work.
4. Return shape: `ParsedManifest { deps: list[Dependency], unpinned: list[str], manifest_kind: str }` where `Dependency { name, ecosystem, raw_version, normalized_version, manifest_line }`.

**Definition of done:**
- Unit tests: package.json with mixed `^`/`~`/`>=` prefixes; requirements.txt with comments, blank lines, unpinned lines (assert they land in `unpinned`), pinned lines; 201-dep fixture → `manifest_too_large`; malformed JSON → clean `error` reason `invalid_manifest` (HTTP 200 wrapper).

**Dependencies:** Phase 2 (needs manifest text + filename).

---

## Phase 4 — Threat intel checks (IOC + OSV.dev)

**Goal:** Produce a merged list of *confirmed* matches for the deps.

**Files:** `data/known_malicious.json`, `app/ioc_check.py`, `app/osv_client.py`, `tests/test_ioc_check.py`.

**Steps:**
1. **Curated IOC list** — `data/known_malicious.json`, schema:
   ```json
   [
     { "package": "axios", "ecosystem": "npm", "version": "1.8.2", "campaign": "2026 Axios RAT dropper", "severity": "critical" },
     { "package": "litellm", "ecosystem": "pypi", "version": "1.82.8", "campaign": "LiteLLM .pth credential harvester", "severity": "critical" }
   ]
   ```
   Populate with **10–15 real entries** — real package/version pairs only, verified against actual advisories. Candidate incidents to verify before committing (research via web search, do not fabricate): Shai-Hulud / TeamPCP npm campaigns (malicious npm packages, e.g. `@shai-hulud/*` / typosquats), Axios 1.8.2 RAT dropper (Mar 2025, npm), LiteLLM 1.82.8 `.pth` credential harvester (Mar 2025, PyPI), plus real PyPI typosquats (e.g. `requests` lookalikes) and real npm malicious-version packages from GitHub Advisory / socket.dev / OSV advisories. For any entry you cannot verify from a primary source, keep the slot but mark it `"unverified": true` with a `TODO verify before shipping` comment — never invent versions.
2. **IOC check** (local, instant, no API): for each dep, exact match on `package` + `ecosystem` + `normalized_version`. Matches → finding with `source: "curated_ioc"`, `severity` and `campaign` from the IOC entry. These deps are removed from the OSV batch.
3. **OSV.dev batch**: `POST https://api.osv.dev/v1/querybatch` for remaining deps:
   ```json
   { "queries": [ { "package": { "name": "lodash", "ecosystem": "npm" }, "version": "4.17.15" } ] }
   ```
   **Before writing the parser, verify the actual response shape with curl** (do not assume schema — e.g. `results[i].vulns[]` with `id`, `severity[]`, `summary`, `affected[]` with `ranges`/`versions`/`database_specific`). Map OSV response → findings with `source: "osv"`, severity derived from the OSV severity/`database_specific.severity` value, and note the OSV advisory id(s) in the explanation context.
   - Batch in chunks (querybatch accepts multiple queries per call — send all remaining deps in one or two calls; 200 max anyway).
   - OSV unreachable / 5xx → **degrade gracefully**: log, and proceed with IOC hits only (do not fail the scan; report can include a `"osv_unavailable": true` flag).
4. **Merge**: IOC findings + OSV findings → single list. Truncate to matches only (this is the entire LLM input). Sort by severity: `critical > high > medium > low`.

**Definition of done:**
- `data/known_malicious.json` has 10–15 entries, each with a real package/version traceable to an advisory (or flagged unverified).
- Unit tests: IOC exact-match (match + near-miss version), merge ordering, OSV response parsing against a recorded fixture (captured from real curl), OSV timeout → degraded path.
- `curl` the real OSV querybatch endpoint during development and save the response as the test fixture.

**Dependencies:** Phase 3 (dep list input).

---

## Phase 5 — Report pipeline & API completion

**Goal:** Wire cache → Groq → deterministic fix_diff → final `/api/scan` response, all error paths as HTTP 200 with `status` field.

**Files:** `app/cache.py`, `app/llm_triage.py`, `app/fix_diff.py`, `app/main.py` (full route), `tests/test_api.py`, `tests/test_fix_diff.py`.

**Steps:**
1. **Cache** (`app/cache.py`): key = `sha256(f"{owner}/{repo}:{commit_sha}")`. Store the full final response JSON in a module-level dict. No TTL. Check **immediately after resolving commit SHA, before any OSV/Groq calls** (i.e. inside the scan flow right after Phase 2's commit resolution). Hit → return stored response with `"cached": true` (mutate the stored copy before returning). Miss → proceed and store at the end.
2. **Groq** (`app/llm_triage.py`): `httpx.AsyncClient.post("https://api.groq.com/openai/v1/chat/completions")` with `Authorization: Bearer {GROQ_API_KEY}`, model `llama-3.3-70b-versatile`. **Skip entirely when merged findings list is empty** → return the clean response directly (`"overall": "clean", "findings": []`).
   - System prompt — use verbatim from PRD:
     ```
     You are a security triage assistant. You will be given a list of confirmed
     vulnerability or compromise matches for a project's dependencies, sourced
     from OSV.dev and known active-campaign indicators of compromise.

     Do not invent, assume, or add any vulnerability, package, or detail not
     present in the input data. Only work with what you are given.

     For each entry, write:
     - A one-sentence plain-English explanation of what happens if exploited
     - The severity, using the value given in the input, do not re-assess it
     - The recommended safe version to upgrade to, using the data given

     Return valid JSON matching this exact schema:
     { "findings": [ { "package": str, "explanation": str, "severity": str, "safe_version": str } ] }

     Sort by severity: critical, high, medium, low.
     ```
   - User message: merged truncated findings list as JSON (include `package`, `installed_version`, `source`, `severity`, `campaign`/OSV summary so the LLM only rephrases confirmed facts).
   - **Defensive parse**: wrap `response.json()` / `json.loads` of the content in try/except. On failure → fall back to returning raw structured data without LLM prose (explanations default to the OSV summary/campaign string), never crash.
   - LLM/API failure (timeout, 5xx) → same fallback path. The scan must complete with structured data regardless.
3. **fix_diff** (`app/fix_diff.py`) — deterministic, computed in backend, **never by the LLM**:
   - Input: the dep's original `manifest_line`, its `normalized_version`, and `safe_version` from the LLM output.
   - `manifest_line_before` = original line. `manifest_line_after` = same line with the version replaced by `safe_version`, preserving the original prefix (`^1.8.2` → `^1.8.3`; `requests==2.31.0` → `requests==2.32.0`).
   - If `safe_version` is missing/empty in LLM output → omit `fix_diff` for that finding rather than emitting a broken diff.
4. **Final response shape** (`app/main.py`):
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
         "installed_version": "1.8.2",
         "source": "curated_ioc",
         "campaign": "2026 RAT dropper campaign",
         "severity": "critical",
         "explanation": "...",
         "safe_version": "1.8.3",
         "fix_diff": {
           "manifest_line_before": "\"axios\": \"^1.8.2\"",
           "manifest_line_after": "\"axios\": \"^1.8.3\""
         }
       }
     ]
   }
   ```
   Clean repo: `"overall": "clean", "findings": []`. Include `"unpinned": [...]` note when requirements.txt had unpinned lines.
5. **Error wrapper**: every expected failure returns **HTTP 200** with `{ "status": "error", "reason": ... }`. Reasons: `invalid_url`, `repo_not_found`, `no_manifest_found`, `manifest_too_large`, `rate_limited` (+`retry_after_seconds`), `invalid_manifest`, `github_api_error`. Never a raw 500 for expected modes. Timeouts per external call (GitHub ~10s, OSV ~10s, Groq ~30s).
6. Sort final findings critical→low before returning.

**Definition of done:**
- `test_api.py` with httpx `AsyncClient` + mocked GitHub/OSV/Groq responses covering: full success, clean repo (assert **no** Groq call made), cache hit on second scan (assert identical body + `cached: true` + zero OSV/Groq calls), each error reason.
- `test_fix_diff.py`: prefix preservation (`^`, `~`, `>=`, `==`), missing safe_version → no diff.
- Manual run against a real repo + real keys produces a plausible report with `fix_diff` lines.
- LLM returns malformed JSON in a mocked test → fallback path returns structured findings.

**Dependencies:** Phases 2, 3, 4.

---

## Phase 6 — Frontend

**Goal:** Single page, no routing, no component library, minimal CSS — 5 states.

**Files:** `frontend/index.html`, `frontend/style.css`, `frontend/app.js`.

**Steps:**
1. **State machine** in `app.js`: `idle | loading | clean | issues | error`. Serve `frontend/` statically from FastAPI (`app.mount("/", StaticFiles(directory="frontend", html=True))`) or run `python -m http.server` in dev — pick one, document it.
2. **Idle**: URL input + Scan button, button `disabled` until input non-empty (listen `input` event).
3. **Loading**: spinner (CSS animation), input + button disabled, static status text ("Scanning repo…").
4. **Result clean**: green banner, repo name (`owner/repo`).
5. **Result issues**: banner with finding count; one card per finding sorted by severity — package name, severity badge (color-coded critical/high/medium/low), explanation, safe version, before/after diff line (code blocks), "copy fixed line" button (`navigator.clipboard.writeText(manifest_line_after)`).
6. **Error**: inline message below the input matching the `reason` (map `repo_not_found` → "Repository not found", `rate_limited` → "GitHub rate limit hit, try again in Ns", etc.), input re-enabled.
7. Fetch `POST /api/scan` with `{ "repo_url": input.value }`, handle non-2xx + network failures → error state with generic message.
8. Minimal CSS only — system fonts, one accent color, no framework, no dark-mode toggle, no animations beyond the spinner.

**Definition of done:**
- Manual pass: enter valid repo → loading → result; clean repo → green; bad repo → error message; button disabled when input empty; copy button works (clipboard permission).
- Page works served from FastAPI static mount and cross-origin (CORS already configured in Phase 1).

**Dependencies:** Phase 5 (API contract).

---

## Phase 7 — Test matrix & verification

**Goal:** Every item from the PRD testing checklist implemented and green.

**Files:** `tests/` additions as needed, manual QA notes.

**Steps** — map PRD checklist items 1–7 to tests (item 8 is the deployed-URL pass in Phase 8):

| # | PRD checklist item | Test | Expected |
|---|---|---|---|
| 1 | Clean repo, pinned deps, no issues | pytest + manual: e.g. `https://github.com/psf/requests` (pinned? verify) or a small pinned-deps repo | `overall: clean`, `findings: []`, no Groq call |
| 2 | Dep pinned to curated IOC entry | pytest (fixture) + manual with a repo containing e.g. `axios@1.8.2` | finding `source: curated_ioc`, critical, campaign text |
| 3 | Old dep version with real CVE | pytest + manual with a repo containing e.g. `lodash@4.17.15` (known CVEs) | finding `source: osv` |
| 4 | Invalid URL (non-github.com) | pytest + manual `https://gitlab.com/a/b` | `invalid_url`, no crash |
| 5 | Valid but nonexistent repo | pytest + manual `https://github.com/this-repo-does-not-exist-xyz/also-no` | `repo_not_found` |
| 6 | No manifest at root | pytest + manual (e.g. repo with only `src/`, or docs-only repo) | `no_manifest_found` |
| 7 | Same repo scanned twice | pytest (mocked) + manual: second call returns identical JSON, `cached: true`, measurably faster | identical result, faster |

1. Write all pytest tests with mocked httpx transports (`httpx.MockTransport`) for deterministic CI runs; keep the manual list for the real-token smoke pass.
2. Keep a `tests/fixtures/` snapshot of a real OSV querybatch response (captured via curl in Phase 4) so tests don't hit the network.
3. Run `pytest` — all green. Run the manual matrix with real `GITHUB_TOKEN`/`GROQ_API_KEY`.

**Definition of done:** 8/8 checklist items demonstrated (7 in CI + manual, 1 in Phase 8 against deployment).

**Dependencies:** Phases 5, 6.

---

## Phase 8 — Deployment hardening

**Goal:** Deployable demo, verified against the deployed URL, no secrets in repo.

**Files:** README (run instructions), env setup.

**Steps:**
1. Set `GITHUB_TOKEN` and `GROQ_API_KEY` as host env vars on the deployment target (e.g. a VPS, Render, or Fly.io). Never commit them. Add `.env` to `.gitignore` (Phase 1).
2. CORS: if frontend/backend are on different domains/ports, set `CORS_ORIGIN` to the frontend origin (Phase 1 middleware reads it). Same-origin → no CORS needed.
3. Run the backend with a real server (`uvicorn app.main:app --host 0.0.0.0 --port 8000` or platform entrypoint).
4. **Checklist item 8**: re-run the full manual matrix against the deployed URL, not localhost — clean repo, IOC-hit repo, OSV-hit repo, invalid URL, nonexistent repo, no-manifest repo, double-scan cache hit.
5. Final sweep: `git status` clean of secrets, `.env.example` present, README documents env setup + run commands.

**Definition of done:** Deployed URL passes all 8 PRD checklist items; env vars live on host only.

**Dependencies:** All prior phases.

---

## Execution order & parallelization notes

- Strictly sequential: Phase 1 → 2 → 3 → 4 → 5 → 6 (API contract), 7 after 5+6, 8 last.
- Parallelizable within phases: Phase 4's IOC research (web verification of entries) can run while Phase 2/3 code is written; Phase 6 frontend scaffolding can start once Phase 5's response contract is frozen; tests can be written alongside each phase's code (TDD per module).
- Phase 4 OSV fixture capture (curl) unblocks Phase 7's offline tests — do it early.

## Risks / watch-items

- **OSV response schema** — verify with curl before parsing (PRD-mandated).
- **IOC accuracy** — fabricated entries would poison the demo's credibility; only verified pairs, flag `unverified` otherwise.
- **Groq malformed output** — defensive parse + structured fallback is mandatory, not optional.
- **GitHub rate limits** — unauthenticated raw fetch is unmetered (good), API calls are token-metered (60/hr default) — cache mitigates re-scans; `rate_limited` path must be clean.
- **LLM never generates claims** — prompt constraints + backend-only `fix_diff` enforce this; do not weaken either.
