"""Phase 4 tests: OSV.dev client — CVSS scoring, severity mapping, batch flow.

The batch response and advisory records used here are recorded fixtures
captured from the live OSV.dev API (curl), so the parsing logic is tested
against real upstream shapes, not hand-written approximations.
"""

import json
from pathlib import Path

import httpx
import pytest

from app.ioc_check import SOURCE_OSV
from app.manifest_parser import Dependency
from app.osv_client import (
    REASON_OSV_UNAVAILABLE,
    OsvClient,
    OsvError,
    _OsvQuery,
    cvss_v3_base_score,
    score_to_severity,
    severity_from_vuln,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _dep(name: str, version: str, ecosystem: str = "npm") -> Dependency:
    return Dependency(
        name=name,
        ecosystem=ecosystem,
        raw_version=version,
        normalized_version=version,
        manifest_line=f'"{name}": "{version}"',
    )


# ---------------------------------------------------------------------------
# cvss_v3_base_score — canonical vectors from the CVSS v3.1 spec
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_v3_base_score_known_vectors(vector: str, expected: float) -> None:
    assert cvss_v3_base_score(vector) == pytest.approx(expected, abs=0.01)


def test_cvss_v3_base_score_scope_changed_raises_score() -> None:
    # Scope-changed vectors get the 1.08 multiplier applied.
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") > cvss_v3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "garbage",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # v4 unsupported
    ],
)
def test_cvss_v3_base_score_invalid_vectors_return_none(vector: str) -> None:
    assert cvss_v3_base_score(vector) is None


# ---------------------------------------------------------------------------
# score_to_severity / severity_from_vuln
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "score,expected",
    [
        (9.8, "critical"),
        (7.5, "high"),
        (5.0, "medium"),
        (2.0, "low"),
        (0.0, "low"),
    ],
)
def test_score_to_severity_boundaries(score: float, expected: str) -> None:
    assert score_to_severity(score) == expected


def test_severity_from_vuln_prefers_github_db_severity() -> None:
    # Real recorded GHSA record — GitHub severity CRITICAL wins over CVSS.
    vuln = _fixture("osv_vuln_GHSA-wx9m-wx4f-4cmg.json")
    assert severity_from_vuln(vuln) == "critical"


def test_severity_from_vuln_high_from_github_db_severity() -> None:
    vuln = _fixture("osv_vuln_GHSA-pjwm-rvh2-c87w.json")
    assert severity_from_vuln(vuln) == "high"


def test_severity_from_vuln_mal_advisory_defaults_high() -> None:
    # MAL-* records carry no severity/CVSS — malicious by definition → high.
    vuln = _fixture("osv_vuln_MAL-2026-2144.json")
    assert severity_from_vuln(vuln) == "high"


def test_severity_from_vuln_empty_record_falls_back_to_medium() -> None:
    assert severity_from_vuln({}) == "medium"


# ---------------------------------------------------------------------------
# OsvClient — batch query + enrichment against recorded fixtures
# ---------------------------------------------------------------------------


def _batch_router(request: httpx.Request) -> httpx.Response:
    """MockTransport router: serves the recorded batch + advisory fixtures."""
    if request.method == "POST" and request.url.path == "/v1/querybatch":
        return httpx.Response(
            200, json=_fixture("osv_querybatch_live.json"), request=request
        )
    if request.method == "GET" and request.url.path.startswith("/v1/vulns/"):
        advisory_id = request.url.path.rsplit("/", 1)[-1]
        fixture_path = FIXTURES / f"osv_vuln_{advisory_id}.json"
        if fixture_path.exists():
            return httpx.Response(
                200, json=json.loads(fixture_path.read_text()), request=request
            )
        return httpx.Response(404, json={}, request=request)
    return httpx.Response(404, json={}, request=request)


async def test_query_batch_parses_recorded_response() -> None:
    transport = httpx.MockTransport(_batch_router)
    async with OsvClient(transport=transport) as client:
        results = await client.query_batch(
            [
                _OsvQuery("lodash", "npm", "4.17.15"),
                _OsvQuery("requests", "pypi", "2.31.0"),
                _OsvQuery("axios", "npm", "1.8.2"),
            ]
        )
    # Recorded fixture: lodash→6 vulns, requests→6, axios→29, order preserved.
    assert len(results) == 3
    assert [len(entry) for entry in results] == [6, 6, 29]
    # Each reference carries at least an OSV id.
    for entry in results:
        for reference in entry:
            assert reference["id"].startswith(("GHSA-", "CVE-", "PYSEC-", "MAL-"))


def _enrich_router(request: httpx.Request) -> httpx.Response:
    """Serves an inline batch that resolves to the recorded GHSA fixtures."""
    if request.method == "POST" and request.url.path == "/v1/querybatch":
        batch = {
            "results": [
                {"vulns": [{"id": "GHSA-wx9m-wx4f-4cmg"}]},  # mistralai
                {"vulns": [{"id": "GHSA-pjwm-rvh2-c87w"}]},  # ua-parser-js
                {"vulns": []},  # safe-pkg: no advisories
            ]
        }
        return httpx.Response(200, json=batch, request=request)
    if request.method == "GET" and request.url.path.startswith("/v1/vulns/"):
        advisory_id = request.url.path.rsplit("/", 1)[-1]
        fixture_path = FIXTURES / f"osv_vuln_{advisory_id}.json"
        if fixture_path.exists():
            return httpx.Response(
                200, json=json.loads(fixture_path.read_text()), request=request
            )
        return httpx.Response(404, json={}, request=request)
    return httpx.Response(404, json={}, request=request)


async def test_check_deps_returns_findings_with_enriched_severity() -> None:
    transport = httpx.MockTransport(_enrich_router)
    async with OsvClient(transport=transport) as client:
        findings = await client.check_deps(
            [
                _dep("mistralai", "2.4.6", ecosystem="pypi"),
                _dep("ua-parser-js", "0.7.29"),
                _dep("safe-pkg", "1.0.0"),
            ]
        )
    # Two deps have advisories; safe-pkg resolves to an empty batch entry.
    assert len(findings) == 2
    assert all(f.source == SOURCE_OSV for f in findings)
    assert all(len(f.advisory_ids) == 1 for f in findings)

    by_package = {f.package: f for f in findings}
    mistralai = by_package["mistralai"]
    assert mistralai.installed_version == "2.4.6"
    assert mistralai.severity == "critical"  # from recorded GHSA db severity
    assert mistralai.campaign == "Malicious dropper in mistralai 2.4.6 PyPI package"
    assert mistralai.advisory_ids == ("GHSA-wx9m-wx4f-4cmg",)
    assert mistralai.known_fixed_versions == ()  # advisory states no fix

    ua = by_package["ua-parser-js"]
    assert ua.severity == "high"
    assert ua.campaign == "Embedded malware in ua-parser-js"
    assert ua.advisory_ids == ("GHSA-pjwm-rvh2-c87w",)
    # Fixed versions extracted from the advisory's affected ranges, deduped.
    assert ua.known_fixed_versions == ("0.7.30", "0.8.1", "1.0.1")

async def test_check_deps_empty_list_is_noop() -> None:
    transport = httpx.MockTransport(_batch_router)
    async with OsvClient(transport=transport) as client:
        assert await client.check_deps([]) == []


async def test_fetch_vulns_skips_missing_advisories() -> None:
    transport = httpx.MockTransport(_batch_router)
    async with OsvClient(transport=transport) as client:
        vulns = await client.fetch_vulns(
            ["GHSA-wx9m-wx4f-4cmg", "GHSA-DOES-NOT-EXIST"]
        )
    assert set(vulns) == {"GHSA-wx9m-wx4f-4cmg"}


# ---------------------------------------------------------------------------
# Degradation contract — OSV unreachable must raise OsvError(osv_unavailable)
# ---------------------------------------------------------------------------


def _failing_router(status_or_exc: int | Exception):
    def router(request: httpx.Request) -> httpx.Response:
        if isinstance(status_or_exc, Exception):
            raise status_or_exc
        return httpx.Response(status_or_exc, json={}, request=request)

    return router


async def test_timeout_raises_osv_unavailable() -> None:
    timeout_exc = httpx.ConnectTimeout("timed out", request=None)
    transport = httpx.MockTransport(_failing_router(timeout_exc))
    async with OsvClient(transport=transport) as client:
        with pytest.raises(OsvError) as excinfo:
            await client.query_batch([_OsvQuery("lodash", "npm", "4.17.15")])
    assert excinfo.value.reason == REASON_OSV_UNAVAILABLE


async def test_server_error_raises_osv_unavailable() -> None:
    transport = httpx.MockTransport(_failing_router(500))
    async with OsvClient(transport=transport) as client:
        with pytest.raises(OsvError) as excinfo:
            await client.query_batch([_OsvQuery("lodash", "npm", "4.17.15")])
    assert excinfo.value.reason == REASON_OSV_UNAVAILABLE


async def test_check_deps_propagates_osv_unavailable() -> None:
    transport = httpx.MockTransport(_failing_router(httpx.ConnectTimeout("down", request=None)))
    async with OsvClient(transport=transport) as client:
        with pytest.raises(OsvError):
            await client.check_deps([_dep("lodash", "4.17.15")])



