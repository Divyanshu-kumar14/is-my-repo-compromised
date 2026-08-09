"""Is My Repo Compromised — FastAPI entrypoint.

Phase 1: runnable skeleton with a /health probe. Refuses to start when
required secrets are missing.

Phase 5: POST /api/scan wires the full report pipeline — GitHub data layer →
manifest parsing → curated IOC + OSV checks → cache → Groq triage →
deterministic fix_diff → final response. Every expected failure returns
HTTP 200 with ``{"status": "error", "reason": ...}``; no raw exceptions
escape to the HTTP layer.
"""

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from app.cache import cache_key, get_cached, set_cached
from app.config import CORS_ORIGIN, validate_required_env
from app.fix_diff import build_fix_diff
from app.github_client import GithubClient, GithubError, parse_github_url
from app.ioc_check import SEVERITY_RANK, check_iocs, merge_findings
from app.llm_triage import GroqTriageClient, TriageEntry, TriageResult
from app.manifest_parser import Dependency, ManifestError, ParsedManifest, parse_manifest
from app.osv_client import OsvClient, OsvError
from app.schemas import ScanRequest

validate_required_env()

app = FastAPI(title="Is My Repo Compromised")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[CORS_ORIGIN],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Root-level manifests we understand, in preference order (both present →
# package.json wins, noted in the response's manifest_found field).
PREFERRED_MANIFESTS = ("package.json", "requirements.txt")


def _error(reason: str, retry_after_seconds: int | None = None) -> dict:
    """HTTP 200 error wrapper — every expected failure uses this shape."""
    payload: dict = {"status": "error", "reason": reason}
    if retry_after_seconds is not None:
        payload["retry_after_seconds"] = retry_after_seconds
    return payload


# Client factories — tests monkeypatch these to inject MockTransports.
def _new_github_client() -> GithubClient:
    return GithubClient()


def _new_osv_client() -> OsvClient:
    return OsvClient()


def _new_groq_client() -> GroqTriageClient:
    return GroqTriageClient()


def _pick_manifest(root_files: list[str]) -> str | None:
    """Pick the manifest to scan, preferring package.json."""
    for candidate in PREFERRED_MANIFESTS:
        if candidate in root_files:
            return candidate
    return None


def _build_finding_payloads(
    entries: list[TriageEntry],
    deps: list[Dependency],
) -> list[dict]:
    """Render triaged entries into the response contract.

    ``fix_diff`` is computed deterministically from the dep's original
    manifest line and the LLM's safe version — the LLM never writes diffs.
    Entries with an empty safe_version omit both safe_version and fix_diff.
    """
    dep_index = {(dep.name.casefold(), dep.normalized_version): dep for dep in deps}

    findings: list[dict] = []
    for entry in entries:
        payload: dict = {
            "package": entry.package,
            "installed_version": entry.installed_version,
            "source": entry.source,
            "explanation": entry.explanation,
            "severity": entry.severity,
            "campaign": entry.campaign,
        }
        if entry.advisory_id:
            payload["advisory_id"] = entry.advisory_id
        if entry.safe_version:
            payload["safe_version"] = entry.safe_version
            dep = dep_index.get((entry.package.casefold(), entry.installed_version))
            if dep is not None:
                fix_diff = build_fix_diff(
                    dep.manifest_line, dep.normalized_version, entry.safe_version
                )
                if fix_diff is not None:
                    payload["fix_diff"] = fix_diff
        findings.append(payload)
    return findings


def _build_response(
    owner: str,
    repo: str,
    manifest_found: str,
    parsed_manifest: ParsedManifest,
    merged_count: int,
    triage: TriageResult,
    osv_unavailable: bool,
) -> dict:
    """Assemble the final completed-scan response envelope."""
    # Final severity ordering (critical → low, stable within a level).
    entries = sorted(
        triage.entries, key=lambda entry: SEVERITY_RANK.get(entry.severity, 3)
    )
    response: dict = {
        "status": "completed",
        "repo": f"{owner}/{repo}",
        "manifest_found": manifest_found,
        "cached": False,
        "overall": "issues_found" if merged_count else "clean",
        "findings": _build_finding_payloads(entries, parsed_manifest.deps),
    }
    if parsed_manifest.unpinned:
        response["unpinned"] = list(parsed_manifest.unpinned)
    if osv_unavailable:
        response["osv_unavailable"] = True
    return response


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/scan")
async def scan(request: ScanRequest) -> dict:
    """Scan one GitHub repo and return the report (HTTP 200, status field)."""
    parsed = parse_github_url(request.repo_url)
    if parsed is None:
        return _error("invalid_url")
    owner, repo = parsed

    try:
        async with _new_github_client() as gh:
            info = await gh.get_repo_info(owner, repo)

            # Cache check goes immediately after commit-SHA resolution, before
            # any OSV/Groq work — a re-scan of an unchanged repo is free.
            key = cache_key(owner, repo, info.commit_sha)
            cached = get_cached(key)
            if cached is not None:
                return cached

            root_files = await gh.list_root_files(owner, repo, info.default_branch)
            manifest_found = _pick_manifest(root_files)
            if manifest_found is None:
                return _error("no_manifest_found")
            content = await gh.fetch_raw(owner, repo, info.default_branch, manifest_found)
    except GithubError as exc:
        return _error(exc.reason, retry_after_seconds=exc.retry_after_seconds)

    try:
        parsed_manifest = parse_manifest(manifest_found, content)
    except ManifestError as exc:
        return _error(exc.reason)

    # Threat checks: local IOC match first; IOC hits leave the OSV batch so
    # no package is ever double-reported.
    ioc_findings, remaining = check_iocs(parsed_manifest.deps)
    osv_findings: list = []
    osv_unavailable = False
    if remaining:
        try:
            async with _new_osv_client() as osv:
                osv_findings = await osv.check_deps(remaining)
        except OsvError:
            # Degrade gracefully: IOC hits still count; flag the gap.
            osv_unavailable = True

    merged = merge_findings(ioc_findings, osv_findings)

    if merged:
        async with _new_groq_client() as groq:
            triage = await groq.triage(merged)
    else:
        # Skip the LLM entirely on a clean repo — nothing to explain.
        triage = TriageResult(entries=[], used_fallback=False)

    response = _build_response(
        owner,
        repo,
        manifest_found,
        parsed_manifest,
        len(merged),
        triage,
        osv_unavailable,
    )
    set_cached(key, response)
    return response


# Phase 6: serve the single-page frontend from FastAPI. Mounted last so the
# API routes above always win path matching; /docs and /openapi.json stay
# available because they were registered when the app was created.
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
