"""OSV.dev vulnerability client: batch query + full-advisory enrichment.

Phase 4 threat source #2. ``POST /v1/querybatch`` returns only advisory IDs
(``{results: [{vulns: [{id, modified}]}]}``) — the full summary/severity/
affected-versions come from ``GET /v1/vulns/{id}`` per advisory, fetched in
parallel after the batch response.

Degradation contract (shared with Phase 5):
- Any transport failure (timeout, DNS, 5xx) raises ``OsvError`` with reason
  ``osv_unavailable``. The scan pipeline catches it, records the flag, and
  proceeds with curated-IOC findings only — a repo is never left unscanned
  because the OSV API was down.
- An advisory with no derivable severity falls back to ``medium`` (or
  ``high`` for ``MAL-*`` IDs, which are malicious by definition).
"""

import asyncio
import math
import re
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from app.ioc_check import Finding, SOURCE_OSV
from app.manifest_parser import Dependency

API_BASE = "https://api.osv.dev"
QUERYBATCH_URL = f"{API_BASE}/v1/querybatch"
VULN_URL = f"{API_BASE}/v1/vulns"

# Structured error reasons (shared constants so later phases can't typo them).
REASON_OSV_UNAVAILABLE = "osv_unavailable"

# GitHub Advisory database_specific.severity values → our qualitative levels.
_GITHUB_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "LOW": "low",
}

# OSV accepts canonical ecosystem names; our manifests use lowercase aliases.
_ECOSYSTEM_ALIASES = {
    "pypi": "PyPI",
    "npm": "npm",
}

# CVSS v3 metric value → weight. Scope-handling for PR is applied in
# _cvss_v3_base_score because it depends on the S metric.
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_SCOPE_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_IMPACT = {"N": 0.0, "L": 0.22, "H": 0.56}

# "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" → dict of metric → value.
_CVSS_V3_VECTOR_RE = re.compile(r"^CVSS:3\.[01]/([A-Z]{1,2}:[A-Z](?:/[A-Z]{1,2}:[A-Z])+)$")

_MAX_BATCH_QUERIES = 200  # OSV querybatch cap is generous; ours is manifest cap.


class OsvError(Exception):
    """Structured error with a machine-readable reason, never a raw exception."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _OsvQuery:
    name: str
    ecosystem: str
    version: str


def _round_up(x: float) -> float:
    """CVSS 'roundup': round to 1 decimal, always up (ceil)."""
    return math.ceil(x * 10 - 1e-9) / 10


def cvss_v3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.x base score from a vector string, or None.

    Implements the CVSS v3.1 base-score formula (scope-aware PR weighting,
    roundup to one decimal). Returns None for unparseable vectors so callers
    can fall through to the next severity source.

    Args:
        vector: e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".

    Returns:
        The base score between 0.0 and 10.0, or None if the vector is invalid.
    """
    match = _CVSS_V3_VECTOR_RE.match(vector.strip())
    if not match:
        return None
    metrics: dict[str, str] = {}
    for part in match.group(1).split("/"):
        key, _, value = part.partition(":")
        metrics[key] = value

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        return None

    av, ac, pr, ui, scope = (
        metrics["AV"],
        metrics["AC"],
        metrics["PR"],
        metrics["UI"],
        metrics["S"],
    )
    conf, integ, avail = metrics["C"], metrics["I"], metrics["A"]

    if (
        av not in _CVSS_AV
        or ac not in _CVSS_AC
        or pr not in _CVSS_PR
        or ui not in _CVSS_UI
        or scope not in ("U", "C")
        or conf not in _CVSS_IMPACT
        or integ not in _CVSS_IMPACT
        or avail not in _CVSS_IMPACT
    ):
        return None

    isc_base = 1.0 - (
        (1.0 - _CVSS_IMPACT[conf])
        * (1.0 - _CVSS_IMPACT[integ])
        * (1.0 - _CVSS_IMPACT[avail])
    )
    # CVSS v3.1: if the impact sub-score is 0 (all impact metrics N),
    # the base score is 0 regardless of exploitability.
    if isc_base <= 0.0:
        return 0.0
    if scope == "C":
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
        pr_weight = _CVSS_PR_SCOPE_CHANGED[pr]
    else:
        impact = 6.42 * isc_base
        pr_weight = _CVSS_PR[pr]

    exploitability = 8.22 * _CVSS_AV[av] * _CVSS_AC[ac] * pr_weight * _CVSS_UI[ui]

    if scope == "C":
        base = _round_up(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = _round_up(min(impact + exploitability, 10.0))
    return base


def score_to_severity(score: float) -> str:
    """Map a CVSS v3 base score to a qualitative severity level."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def severity_from_vuln(vuln: dict) -> str:
    """Derive a qualitative severity from an OSV advisory record.

    Resolution order (first hit wins):
    1. GitHub Advisory ``database_specific.severity`` (GHSA entries).
    2. A parseable CVSS v3 vector in ``severity[]``.
    3. ``MAL-*`` advisory IDs → ``high`` (malicious by definition).
    4. Fallback ``medium``.
    """
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        gh_severity = db_specific.get("severity")
        if isinstance(gh_severity, str):
            mapped = _GITHUB_SEVERITY.get(gh_severity.upper())
            if mapped:
                return mapped

    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict) or entry.get("type") not in ("CVSS_V3", "CVSS_V3.1"):
            continue
        score = cvss_v3_base_score(str(entry.get("score", "")))
        if score is not None:
            return score_to_severity(score)

    if str(vuln.get("id", "")).startswith("MAL-"):
        return "high"
    return "medium"


def _osv_ecosystem(ecosystem: str) -> str:
    """Map a manifest ecosystem to OSV's canonical name."""
    return _ECOSYSTEM_ALIASES.get(ecosystem.casefold(), ecosystem)


class OsvClient:
    """Async OSV.dev client. Injectable transport for tests, same as GithubClient."""

    def __init__(
        self,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "OsvClient":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _request(self, method: str, url: str, **kwargs: object) -> httpx.Response:
        """Perform an OSV API call, mapping failures to osv_unavailable."""
        try:
            response = await self._client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise OsvError(REASON_OSV_UNAVAILABLE) from exc
        if response.status_code != 200:
            raise OsvError(REASON_OSV_UNAVAILABLE)
        return response

    async def query_batch(self, queries: list[_OsvQuery]) -> list[list[dict]]:
        """Query OSV for all deps in one batch call.

        Returns one entry per query in input order — a list of advisory
        references (``[{"id": ..., "modified": ...}]``) per dep, empty list
        when a dep has no known advisories.
        """
        if not queries:
            return []
        payload = {
            "queries": [
                {
                    "package": {
                        "name": q.name,
                        "ecosystem": _osv_ecosystem(q.ecosystem),
                    },
                    "version": q.version,
                }
                for q in queries
            ]
        }
        response = await self._request(
            "POST", QUERYBATCH_URL, json=payload
        )
        data = response.json()
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            raise OsvError(REASON_OSV_UNAVAILABLE)
        # OSV guarantees result order matches input; pad if the API under-returns.
        padded = list(results) + [{} for _ in range(len(queries) - len(results))]
        return [
            [v for v in (entry.get("vulns") or []) if isinstance(v, dict)]
            for entry in padded[: len(queries)]
        ]

    async def fetch_vulns(self, advisory_ids: list[str]) -> dict[str, dict]:
        """Fetch full advisory records for a set of IDs, in parallel.

        Args:
            advisory_ids: OSV advisory IDs to enrich.

        Returns:
            A mapping of ID → advisory record. Missing IDs (404) are omitted
            rather than failing the whole scan — a stale batch result should
            not take down the run.
        """
        if not advisory_ids:
            return {}

        async def fetch_one(advisory_id: str) -> tuple[str, dict] | None:
            try:
                response = await self._request(
                    "GET", f"{VULN_URL}/{quote(advisory_id, safe='')}"
                )
            except OsvError:
                return None
            return advisory_id, response.json()

        results = await asyncio.gather(*(fetch_one(aid) for aid in advisory_ids))
        # gather returns None for 404s (fetch_one's early return) — filter
        # before unpacking so a missing advisory can't crash the scan.
        return dict(result for result in results if result is not None)

    async def check_deps(self, deps: list[Dependency]) -> list[Finding]:
        """Run the full OSV flow over a dependency list.

        Args:
            deps: Dependencies to check (should already exclude curated-IOC
                hits — ioc_check.check_iocs returns the remaining list).

        Returns:
            One Finding per (dep, advisory) pair, unsorted. Callers merge
            with curated-IOC findings via ``ioc_check.merge_findings``.
        """
        queries = [
            _OsvQuery(dep.name, dep.ecosystem, dep.normalized_version) for dep in deps
        ]
        results = await self.query_batch(queries)
        advisory_ids = sorted({
            v.get("id") for entry in results for v in entry if v.get("id")
        })
        vulns = await self.fetch_vulns(advisory_ids)

        findings: list[Finding] = []
        for dep, entry in zip(deps, results):
            for reference in entry:
                advisory_id = reference.get("id")
                vuln = vulns.get(advisory_id) if advisory_id else None
                if vuln is None:
                    continue
                summary = vuln.get("summary")
                findings.append(
                    Finding(
                        package=dep.name,
                        installed_version=dep.normalized_version,
                        source=SOURCE_OSV,
                        severity=severity_from_vuln(vuln),
                        campaign=str(summary) if summary else None,
                        advisory_ids=(advisory_id,),
                        known_fixed_versions=_fixed_versions(vuln),
                    )
                )
        return findings


def _fixed_versions(vuln: dict) -> tuple[str, ...]:
    """Collect the versions that fix an advisory from its ``affected`` ranges.

    OSV encodes fixes as ``ranges[].events[].fixed`` (e.g. SEMVER
    ``[{"introduced": "0"}, {"fixed": "6.14.1"}]``). Returns an empty
    tuple when the advisory states no fix, so the LLM never fabricates one.
    """
    versions: list[str] = []
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed and fixed not in versions:
                    versions.append(fixed)
    return tuple(versions)
