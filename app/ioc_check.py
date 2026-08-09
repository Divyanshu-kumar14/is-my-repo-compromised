"""Curated IOC matching: exact-match deps against a known-malicious list.

Phase 4 checks a repository against two threat sources:

1. A local curated list of known-malicious package versions
   (``data/known_malicious.json``) — instant, offline, no API dependency.
2. The OSV.dev vulnerability database (``app/osv_client.py``).

This module owns the curated-IOC half and the shared ``Finding`` shape used
to merge results from both sources. Matching is an exact match on
(ecosystem, package, normalized version) — near-miss versions are *not*
flagged here; they surface via OSV instead. Every IOC hit is removed from
the OSV batch so a package is never reported twice for the same issue.
"""

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.manifest_parser import Dependency

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_IOC_PATH = DATA_DIR / "known_malicious.json"

# Ordering used when merging IOC + OSV findings (critical first, stable).
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Findings from this source are exact matches against the curated list.
SOURCE_CURATED_IOC = "curated_ioc"
# Findings from this source were reported by OSV.dev.
SOURCE_OSV = "osv"

_VALID_SEVERITIES = frozenset(SEVERITY_RANK)


@dataclass(frozen=True)
class Finding:
    """A single threat finding for one installed package version.

    Attributes:
        package: The package name as it appears in the manifest.
        installed_version: The normalized installed version.
        source: SOURCE_CURATED_IOC or SOURCE_OSV.
        severity: critical | high | medium | low.
        campaign: Human-readable campaign/summary text (IOC campaign or
            OSV summary). None when the advisory has no summary.
        advisory_ids: OSV advisory IDs (e.g. GHSA-xxxx / MAL-2026-xxxx).
            Empty for curated-IOC findings (use the IOC advisory field).
        known_fixed_versions: Versions that fix this finding, extracted from
            OSV advisory ``affected`` ranges. Empty when the advisory does not
            state a fix (or for curated-IOC findings).
    """

    package: str
    installed_version: str
    source: str
    severity: str
    campaign: str | None
    advisory_ids: tuple[str, ...] = ()
    known_fixed_versions: tuple[str, ...] = ()


@dataclass(frozen=True)
class IocEntry:
    """One row of ``data/known_malicious.json``."""

    package: str
    ecosystem: str
    version: str
    campaign: str
    severity: str
    advisory: str


@lru_cache(maxsize=1)
def _load_ioc_entries(path: Path | None = None) -> tuple[IocEntry, ...]:
    """Load and validate the curated IOC list (cached for the process).

    Raises:
        ValueError: If the file is missing, malformed, or contains an entry
            with an invalid severity or a missing field.
    """
    ioc_path = path or DEFAULT_IOC_PATH
    try:
        raw = json.loads(ioc_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read IOC list {ioc_path}: {exc}") from exc

    if not isinstance(raw, list):
        raise ValueError("IOC list must be a JSON array of entries")

    return _validate_entries(raw)


def load_iocs(path: Path | None = None) -> tuple[IocEntry, ...]:
    """Return the curated IOC entries, optionally from a custom path.

    ``lru_cache`` only applies to the default path; a custom path is loaded
    fresh so tests can point at fixture files.
    """
    if path is not None and path != DEFAULT_IOC_PATH:
        # Bypass the cache for non-default paths (test fixtures).
        ioc_path = path
        try:
            raw = json.loads(ioc_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read IOC list {ioc_path}: {exc}") from exc
        if not isinstance(raw, list):
            raise ValueError("IOC list must be a JSON array of entries")
        return _validate_entries(raw)
    return _load_ioc_entries(path)


def _validate_entries(raw: list[Any]) -> tuple[IocEntry, ...]:
    """Shared validation for raw IOC JSON (used by cached + custom loads)."""
    entries: list[IocEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(f"invalid IOC entry (not an object): {item!r}")
        try:
            entry = IocEntry(
                package=str(item["package"]),
                ecosystem=str(item["ecosystem"]).casefold(),
                version=str(item["version"]),
                campaign=str(item["campaign"]),
                severity=str(item["severity"]).casefold(),
                advisory=str(item["advisory"]),
            )
        except KeyError as exc:
            raise ValueError(f"IOC entry missing required field {exc}: {item!r}") from exc
        if entry.severity not in _VALID_SEVERITIES:
            raise ValueError(f"invalid IOC severity {entry.severity!r} in {item!r}")
        entries.append(entry)
    return tuple(entries)


def _ioc_match_key(ecosystem: str, package: str) -> tuple[str, str]:
    """Normalize an ecosystem/package pair for case-insensitive matching.

    npm and PyPI both treat package names case-insensitively on install, so
    IOC matching folds case on both the ecosystem and the package name.
    """
    return ecosystem.casefold(), package.casefold()


def check_iocs(
    deps: list[Dependency],
    iocs: tuple[IocEntry, ...] | None = None,
) -> tuple[list[Finding], list[Dependency]]:
    """Exact-match dependencies against the curated IOC list.

    Args:
        deps: Dependencies parsed from the manifest.
        iocs: IOC entries to match against (defaults to the curated list).

    Returns:
        A tuple of ``(findings, remaining_deps)``:

        - ``findings``: one ``Finding`` per matched dep, in dependency order.
        - ``remaining_deps``: the deps that did *not* match — these are the
          ones to send to the OSV batch query, so an IOC-hit package is
          never double-reported.
    """
    if iocs is None:
        iocs = _load_ioc_entries()

    # Index: (ecosystem, package) -> list of matching versions.
    index: dict[tuple[str, str], list[IocEntry]] = {}
    for entry in iocs:
        index.setdefault(_ioc_match_key(entry.ecosystem, entry.package), []).append(entry)

    findings: list[Finding] = []
    remaining: list[Dependency] = []
    for dep in deps:
        entries = index.get(_ioc_match_key(dep.ecosystem, dep.name))
        hit: IocEntry | None = None
        if entries:
            for candidate in entries:
                if candidate.version == dep.normalized_version:
                    hit = candidate
                    break
        if hit is not None:
            findings.append(
                Finding(
                    package=dep.name,
                    installed_version=dep.normalized_version,
                    source=SOURCE_CURATED_IOC,
                    severity=hit.severity,
                    campaign=hit.campaign,
                    advisory_ids=(hit.advisory,),
                )
            )
        else:
            remaining.append(dep)
    return findings, remaining


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings by severity (critical → low), preserving input order
    for equal severities (stable sort)."""
    return sorted(findings, key=lambda f: SEVERITY_RANK.get(f.severity, 3))


def merge_findings(*groups: list[Finding]) -> list[Finding]:
    """Merge finding groups (IOC + OSV), dedupe, and sort by severity.

    Dedupe key is (package, installed_version, source, advisory_ids) so the
    same advisory for the same package version is reported once.
    """
    seen: set[tuple[str, str, str, tuple[str, ...]]] = set()
    merged: list[Finding] = []
    for group in groups:
        for finding in group:
            key = (
                finding.package,
                finding.installed_version,
                finding.source,
                finding.advisory_ids,
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(finding)
    return sort_findings(merged)
