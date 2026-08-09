# PRD: Is My Repo Compromised

## Objective
Given a GitHub repo URL: detect root-level dependency manifests, cross-reference dependencies against known-malicious IOCs + OSV.dev, return a severity-sorted plain-English report. LLM explains/prioritizes confirmed hits only — never generates vulnerability claims itself.

## Non-goals — do not build
- Monorepo / subdirectory manifest recursion — root only
- Private repo support
- Auth, accounts, scan history
- **Real GitHub PR creation** — no forking, no write-scope OAuth, no committing to any repo. Explicitly descoped: requires async fork handling, OAuth, and risks looking like spam-bot activity against repos the user doesn't own. Suggested-fix diff (below) delivers the same demo payoff with zero write access.
- Lockfile parsing (package-lock.json, poetry.lock) — manifest files only
- Manifest types beyond `package.json` and `requirements.txt` for v1

## Architecture
```
repo URL → parse owner/repo → resolve default branch (GitHub API)
  → list root contents, detect manifest (GitHub API)
  → fetch raw manifest (raw.githubusercontent.com)
  → parse dependency name+version pairs
  → check cache (key: owner/repo + commit SHA) → if hit, return cached report, stop
  → check curated IOC list (local JSON, instant)
  → batch query OSV.dev for remaining deps
  → merge IOC + OSV hits, truncate to matches only
  → single Groq LLM call: explain + prioritize
  → cache report → return
```

## Backend

**Stack:** FastAPI, httpx (async), in-memory dict cache — no external cache service.

**Env vars:** `GITHUB_TOKEN` (public_repo read scope), `GROQ_API_KEY`. Fail fast on startup if either missing.

### `POST /api/scan`

Request:
```json
{ "repo_url": "https://github.com/owner/repo" }
```

Success response:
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
Clean repo: `"overall": "clean", "findings": []`.

Error responses — always HTTP 200 with a status field, never a raw 500 for expected failure modes:
```json
{ "status": "error", "reason": "repo_not_found" }
{ "status": "error", "reason": "no_manifest_found" }
{ "status": "error", "reason": "invalid_url" }
{ "status": "error", "reason": "manifest_too_large" }
{ "status": "error", "reason": "rate_limited", "retry_after_seconds": 30 }
```

### GitHub integration
```
GET https://api.github.com/repos/{owner}/{repo}
Authorization: Bearer {GITHUB_TOKEN}
```
→ extract `default_branch`. 404 → `repo_not_found`.

```
GET https://api.github.com/repos/{owner}/{repo}/contents/?ref={default_branch}
Authorization: Bearer {GITHUB_TOKEN}
```
→ scan for `package.json`, `requirements.txt` at root only. Neither found → `no_manifest_found`. Both found → prefer `package.json`.

```
GET https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{filename}
```
→ no auth, unmetered, use for file content.

### Dependency parsing
- `package.json`: `dependencies` + `devDependencies`, strip `^`/`~`/`>=` prefixes
- `requirements.txt`: lines matching `name==version` or `name>=version`, skip comments/blank lines, skip unpinned lines (note in report, don't drop silently)
- Cap 200 deps total. Beyond that → `manifest_too_large`.

### Curated IOC list
`data/known_malicious.json`:
```json
[
  { "package": "axios", "ecosystem": "npm", "version": "1.8.2", "campaign": "2026 Axios RAT dropper", "severity": "critical" },
  { "package": "litellm", "ecosystem": "pypi", "version": "1.82.8", "campaign": "LiteLLM .pth credential harvester", "severity": "critical" }
]
```
Populate with 10-15 real entries (Shai-Hulud/TeamPCP, Axios, LiteLLM) — real package/version pairs only, verify against actual advisories, do not fabricate. Check this list before OSV.dev — local, no API call.

### OSV.dev integration
Only query deps not already flagged by the IOC list.
```
POST https://api.osv.dev/v1/querybatch
{ "queries": [ { "package": { "name": "lodash", "ecosystem": "npm" }, "version": "4.17.15" } ] }
```
Inspect actual response shape via curl before writing the parser — do not assume schema.

### Caching
Key: SHA-256 of `owner/repo` + resolved commit SHA of default branch. Store full response JSON, in-memory, no TTL. Check immediately after resolving commit SHA, before OSV.dev/Groq calls.

### Groq integration
Model: `llama-3.3-70b-versatile`. Skip LLM entirely if merged findings list is empty — return clean response directly.

System prompt:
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
User message: merged, truncated findings list as JSON.

After the LLM response, backend computes `fix_diff` per finding deterministically (not via LLM — this is a string substitution of the manifest line, version bumped to `safe_version`). Do not ask the LLM to generate the diff; it must be exact and reproducible.

Parse LLM response defensively (try/except). On parse failure, fall back to returning raw structured data without LLM prose rather than crashing.

## Frontend
Single page, no routing.

States:
1. Idle — URL input + Scan button, disabled until non-empty
2. Loading — spinner, input disabled, static status text
3. Result clean — green banner, repo name
4. Result issues — banner with count + one card per finding, sorted by severity (package, severity badge, explanation, safe version, before/after diff line, "copy fixed line" button)
5. Error — inline message below input matching the error reason, input re-enabled

No component library. Minimal CSS only.

## Testing checklist — implement and verify before deploy
1. Clean repo, pinned deps, no issues → `clean`
2. Repo with a dep pinned to a curated IOC entry → finding with `source: curated_ioc`
3. Repo with an old dep version with a real CVE → finding with `source: osv`
4. Invalid URL (non-github.com) → `invalid_url`, no crash
5. Valid but nonexistent repo → `repo_not_found`
6. Repo with no manifest at root → `no_manifest_found`
7. Same repo scanned twice → second call cache hit, identical result, faster
8. All above verified against deployed URL, not just localhost

## Deployment
Set `GITHUB_TOKEN`, `GROQ_API_KEY` as host env vars, never commit. Configure CORS if frontend/backend are on different domains/ports.
