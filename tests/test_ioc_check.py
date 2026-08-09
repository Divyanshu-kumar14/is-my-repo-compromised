"""Phase 4 tests: curated-IOC matching + finding merge/sort.

The curated list in ``data/known_malicious.json`` is treated as the real
source of truth — tests load it directly (default path) so a regression in
the data file (bad severity, missing field) fails loudly here.
"""

from pathlib import Path

import pytest

from app.ioc_check import (
    DEFAULT_IOC_PATH,
    SEVERITY_RANK,
    SOURCE_CURATED_IOC,
    SOURCE_OSV,
    Finding,
    check_iocs,
    load_iocs,
    merge_findings,
    sort_findings,
)
from app.manifest_parser import Dependency

FIXTURES = Path(__file__).parent / "fixtures"


def _dep(name: str, version: str, ecosystem: str = "npm") -> Dependency:
    """Build a Dependency as manifest_parser would emit it."""
    return Dependency(
        name=name,
        ecosystem=ecosystem,
        raw_version=version,
        normalized_version=version,
        manifest_line=f'"{name}": "{version}"',
    )


def _finding(
    package: str,
    version: str,
    severity: str,
    source: str = SOURCE_OSV,
    campaign: str | None = None,
    advisory_ids: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        package=package,
        installed_version=version,
        source=source,
        severity=severity,
        campaign=campaign,
        advisory_ids=advisory_ids,
    )


# ---------------------------------------------------------------------------
# load_iocs — the curated data file is valid and complete
# ---------------------------------------------------------------------------


def test_curated_ioc_file_is_readable_and_nonempty() -> None:
    entries = load_iocs()
    assert len(entries) >= 10  # plan DoD: 10-15 real entries
    assert entries[0].package == "axios"
    assert entries[0].version == "1.14.1"


def test_curated_ioc_file_has_only_valid_severities() -> None:
    for entry in load_iocs():
        assert entry.severity in SEVERITY_RANK, f"bad severity {entry.severity!r}"


def test_curated_ioc_file_has_expected_known_entry() -> None:
    entries = load_iocs()
    litellm = [e for e in entries if e.package == "litellm" and e.version == "1.82.8"]
    assert len(litellm) == 1
    assert litellm[0].ecosystem == "pypi"
    assert litellm[0].severity == "critical"
    assert litellm[0].advisory == "MAL-2026-2144"


def test_ioc_file_ecosystems_normalized_to_lowercase() -> None:
    for entry in load_iocs():
        assert entry.ecosystem == entry.ecosystem.casefold()


# ---------------------------------------------------------------------------
# check_iocs — exact-match semantics
# ---------------------------------------------------------------------------


def test_exact_match_returns_finding() -> None:
    deps = [_dep("axios", "1.14.1")]
    findings, remaining = check_iocs(deps)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.package == "axios"
    assert finding.installed_version == "1.14.1"
    assert finding.source == SOURCE_CURATED_IOC
    assert finding.severity == "critical"
    assert finding.advisory_ids == ("MAL-2026-2307",)
    assert remaining == []


def test_near_miss_version_is_not_flagged() -> None:
    deps = [_dep("axios", "1.14.2")]  # not in the list; legit next patch
    findings, remaining = check_iocs(deps)
    assert findings == []
    assert remaining == deps


def test_near_miss_ecosystem_is_not_flagged() -> None:
    # axios 1.14.1 is malicious on npm; a pypi package named axios is unrelated.
    deps = [_dep("axios", "1.14.1", ecosystem="pypi")]
    findings, remaining = check_iocs(deps)
    assert findings == []
    assert remaining == deps


def test_matched_deps_removed_from_osv_batch() -> None:
    deps = [
        _dep("axios", "1.14.1"),
        _dep("lodash", "4.17.21"),
        _dep("litellm", "1.82.8", ecosystem="pypi"),
    ]
    findings, remaining = check_iocs(deps)
    assert [f.package for f in findings] == ["axios", "litellm"]
    assert [d.name for d in remaining] == ["lodash"]


def test_multi_version_ioc_entry_matches_only_exact_version() -> None:
    deps = [_dep("ua-parser-js", "0.7.28"), _dep("ua-parser-js", "0.7.29")]
    findings, remaining = check_iocs(deps)
    assert [f.installed_version for f in findings] == ["0.7.29"]
    assert [d.normalized_version for d in remaining] == ["0.7.28"]


def test_case_insensitive_package_match() -> None:
    # npm/PyPI treat names case-insensitively; matching folds case.
    deps = [_dep("AXIOS", "1.14.1")]
    findings, _ = check_iocs(deps)
    assert len(findings) == 1
    assert findings[0].package == "AXIOS"


def test_custom_ioc_list_via_argument() -> None:
    # A caller can inject their own IOC list (no cache interference).
    custom_iocs = load_iocs(DEFAULT_IOC_PATH)
    deps = [_dep("lodash", "4.17.21")]
    findings, remaining = check_iocs(deps, iocs=custom_iocs)
    assert findings == []
    assert remaining == deps


# ---------------------------------------------------------------------------
# sort_findings / merge_findings — severity ordering and dedupe
# ---------------------------------------------------------------------------


def test_sort_findings_orders_by_severity() -> None:
    findings = [
        _finding("a", "1", "medium"),
        _finding("b", "1", "critical"),
        _finding("c", "1", "low"),
        _finding("d", "1", "high"),
    ]
    sorted_findings = sort_findings(findings)
    assert [f.severity for f in sorted_findings] == [
        "critical",
        "high",
        "medium",
        "low",
    ]


def test_sort_findings_is_stable_for_equal_severity() -> None:
    findings = [
        _finding("a", "1", "high"),
        _finding("b", "1", "high"),
        _finding("c", "1", "low"),
    ]
    sorted_findings = sort_findings(findings)
    assert [f.package for f in sorted_findings[:2]] == ["a", "b"]


def test_merge_findings_combines_ioc_and_osv() -> None:
    ioc_findings = [_finding("axios", "1.14.1", "critical", source=SOURCE_CURATED_IOC)]
    osv_findings = [_finding("lodash", "4.17.21", "medium")]
    merged = merge_findings(ioc_findings, osv_findings)
    assert [f.package for f in merged] == ["axios", "lodash"]


def test_merge_findings_dedupes_identical_findings() -> None:
    dup = _finding("lodash", "4.17.21", "medium")
    merged = merge_findings([dup], [dup])
    assert len(merged) == 1


def test_merge_findings_keeps_distinct_advisories_for_same_package() -> None:
    a = _finding("pkg", "1.0.0", "high", advisory_ids=("GHSA-aaa",))
    b = _finding("pkg", "1.0.0", "high", advisory_ids=("GHSA-bbb",))
    merged = merge_findings([a, b])
    assert len(merged) == 2
