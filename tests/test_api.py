"""Phase 5 tests: full POST /api/scan pipeline over ASGI with mocked transports.

Every upstream call (GitHub API, raw fetch, OSV.dev, Groq) is served by an
``httpx.MockTransport`` injected through ``app.main``'s client factories, so
the suite is deterministic and offline. Covers: full success with fix_diff,
clean repo (no Groq call), cache hit on second scan (zero OSV/Groq calls),
every error reason, OSV degradation, and the LLM malformed-JSON fallback.
"""

import json
from pathlib import Path

import httpx
import pytest

import app.main as main
from app.github_client import GithubClient
from app.llm_triage import GroqTriageClient, SYSTEM_PROMPT, TriageEntry
from app.osv_client import OsvClient

FIXTURES = Path(__file__).parent / "fixtures"

SCAN_URL = "http://test/api/scan"


@pytest.fixture
async def client():
    transport = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


def _patch_clients(monkeypatch, github=None, osv=None, groq=None) -> None:
    """Inject MockTransport-backed clients into app.main's factories."""
    if github is not None:
        monkeypatch.setattr(
            main, "_new_github_client", lambda: GithubClient(transport=github)
        )
    if osv is not None:
        monkeypatch.setattr(main, "_new_osv_client", lambda: OsvClient(transport=osv))
    if groq is not None:
        monkeypatch.setattr(
            main, "_new_groq_client", lambda: GroqTriageClient(transport=groq)
        )


def _boom(message: str):
    """A transport handler that fails loudly — proves a call was attempted."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(message)

    return handler


def make_github_handler(
    *,
    repo_status: int = 200,
    manifest: str | None = "package.json",
    manifest_body: str = "{}",
    extra_files: tuple[str, ...] = (),
    retry_after: str | None = None,
):
    """Router for api.github.com + raw.githubusercontent.com for psf/requests."""
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        path = request.url.path
        if path == "/repos/psf/requests":
            headers = {"Retry-After": retry_after} if retry_after is not None else {}
            return httpx.Response(
                repo_status, json={"default_branch": "main"}, headers=headers
            )
        if path == "/repos/psf/requests/commits/main":
            return httpx.Response(200, json={"sha": "commit-abc"})
        if path == "/repos/psf/requests/contents/":
            files = [{"name": "src", "type": "dir"}]
            if manifest is not None:
                files.append({"name": manifest, "type": "file"})
            files += [{"name": name, "type": "file"} for name in extra_files]
            return httpx.Response(200, json=files)
        if path.startswith("/psf/requests/main/"):
            return httpx.Response(200, content=manifest_body.encode("utf-8"))
        return httpx.Response(404, json={})

    return handler, calls


def make_osv_handler(*, batch: dict | None = None, fail: Exception | None = None):
    """Router for api.osv.dev — batch query + per-advisory fixtures."""
    calls = {"batch": 0, "vulns": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if fail is not None:
            raise fail
        if request.method == "POST" and request.url.path == "/v1/querybatch":
            calls["batch"] += 1
            return httpx.Response(
                200, json=batch if batch is not None else {"results": []}
            )
        if request.method == "GET" and request.url.path.startswith("/v1/vulns/"):
            calls["vulns"] += 1
            advisory_id = request.url.path.rsplit("/", 1)[-1]
            fixture_path = FIXTURES / f"osv_vuln_{advisory_id}.json"
            if fixture_path.exists():
                return httpx.Response(
                    200, json=json.loads(fixture_path.read_text())
                )
            return httpx.Response(404, json={})
        return httpx.Response(404, json={})

    return handler, calls


def make_groq_handler(
    *,
    content: str = '{"findings": []}',
    status: int = 200,
    fail: Exception | None = None,
    capture: list | None = None,
):
    """Router for api.groq.com chat completions."""
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if capture is not None:
            capture.append(json.loads(request.content))
        if fail is not None:
            raise fail
        if status != 200:
            return httpx.Response(status, json={})
        return httpx.Response(
            200, json={"choices": [{"message": {"content": content}}]}
        )

    return handler, calls


# ---------------------------------------------------------------------------
# Full success — curated IOC hit + Groq triage + deterministic fix_diff
# ---------------------------------------------------------------------------


async def test_scan_success_with_ioc_hit_and_fix_diff(
    client, monkeypatch
) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    osv_boom = _boom("osv must not be called for IOC-hit-only manifests")
    groq_capture: list = []
    groq_content = json.dumps(
        {
            "findings": [
                {
                    "package": "axios",
                    "explanation": "The malicious build exfiltrates secrets.",
                    "severity": "critical",
                    "safe_version": "0.30.5",
                }
            ]
        }
    )
    groq_handler, groq_calls = make_groq_handler(
        content=groq_content, capture=groq_capture
    )
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_boom),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["repo"] == "psf/requests"
    assert body["manifest_found"] == "package.json"
    assert body["cached"] is False
    assert body["overall"] == "issues_found"
    assert "unpinned" not in body
    assert "osv_unavailable" not in body

    finding = body["findings"][0]
    assert finding["package"] == "axios"
    assert finding["installed_version"] == "0.30.4"
    assert finding["source"] == "curated_ioc"
    assert finding["advisory_id"] == "MAL-2026-2307"
    assert finding["severity"] == "critical"
    assert "Axios" in finding["campaign"]
    assert finding["explanation"] == "The malicious build exfiltrates secrets."
    assert finding["safe_version"] == "0.30.5"
    assert finding["fix_diff"] == {
        "manifest_line_before": '"axios": "^0.30.4"',
        "manifest_line_after": '"axios": "^0.30.5"',
    }

    # Groq payload: verbatim system prompt, confirmed facts only.
    assert groq_calls["count"] == 1
    sent = groq_capture[0]
    assert sent["model"] == "llama-3.3-70b-versatile"
    assert sent["messages"][0]["role"] == "system"
    assert sent["messages"][0]["content"] == SYSTEM_PROMPT
    user_facts = json.loads(sent["messages"][1]["content"])
    assert user_facts == [
        {
            "package": "axios",
            "installed_version": "0.30.4",
            "source": "curated_ioc",
            "severity": "critical",
            "campaign": user_facts[0]["campaign"],
            "advisory_ids": ["MAL-2026-2307"],
            "known_fixed_versions": [],
        }
    ]


def test_finding_payload_omits_advisory_id_when_empty() -> None:
    """The advisory_id key is absent from the payload, not blank."""
    entry = TriageEntry(
        package="axios",
        installed_version="0.30.4",
        source="curated_ioc",
        severity="critical",
        campaign="test campaign",
        explanation="test explanation",
        safe_version="",
    )
    payload = main._build_finding_payloads([entry], [])
    assert payload[0]["package"] == "axios"
    assert "advisory_id" not in payload[0]



# ---------------------------------------------------------------------------
# Clean repo — findings empty, Groq never called
# ---------------------------------------------------------------------------


async def test_scan_clean_repo_skips_groq(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"lodash": "^4.17.21"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    osv_handler, osv_calls = make_osv_handler(batch={"results": [{"vulns": []}]})
    groq_boom = _boom("groq must not be called for a clean repo")
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_boom),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["overall"] == "clean"
    assert body["findings"] == []
    # The dep was sent to OSV (checked), came back clean.
    assert osv_calls["batch"] == 1


# ---------------------------------------------------------------------------
# Cache — second scan of an unchanged repo makes zero OSV/Groq calls
# ---------------------------------------------------------------------------


async def test_scan_cache_hit_second_scan(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4", "lodash": "^4.17.21"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    groq_content = json.dumps(
        {
            "findings": [
                {
                    "package": "axios",
                    "explanation": "Exfiltration.",
                    "severity": "critical",
                    "safe_version": "0.30.5",
                }
            ]
        }
    )
    groq_handler, groq_calls = make_groq_handler(content=groq_content)
    osv_handler, osv_calls = make_osv_handler(batch={"results": [{"vulns": []}]})
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_handler),
    )
    payload = {"repo_url": "https://github.com/psf/requests"}

    first = (await client.post(SCAN_URL, json=payload)).json()
    assert first["cached"] is False
    assert first["findings"]

    # Second scan: OSV and Groq must never be touched (cache hit before them).
    monkeypatch.setattr(main, "_new_osv_client", lambda: OsvClient(transport=httpx.MockTransport(_boom("osv called on cache hit"))))
    monkeypatch.setattr(main, "_new_groq_client", lambda: GroqTriageClient(transport=httpx.MockTransport(_boom("groq called on cache hit"))))

    second = (await client.post(SCAN_URL, json=payload)).json()

    assert second["cached"] is True
    assert second == {**first, "cached": True}
    assert osv_calls["batch"] == 1  # only the first scan queried OSV
    assert groq_calls["count"] == 1  # only the first scan called Groq


# ---------------------------------------------------------------------------
# Error wrapper — every expected failure is HTTP 200 with a reason
# ---------------------------------------------------------------------------


async def test_scan_invalid_url(client, monkeypatch) -> None:
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(_boom("no network for invalid URL")),
        osv=httpx.MockTransport(_boom("no network for invalid URL")),
        groq=httpx.MockTransport(_boom("no network for invalid URL")),
    )
    response = await client.post(
        SCAN_URL, json={"repo_url": "https://gitlab.com/a/b"}
    )
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "invalid_url"}


async def test_scan_repo_not_found(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(repo_status=404)
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "repo_not_found"}


async def test_scan_rate_limited_with_retry_after(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(repo_status=403, retry_after="120")
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {
        "status": "error",
        "reason": "rate_limited",
        "retry_after_seconds": 120,
    }


async def test_scan_github_api_error(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(repo_status=500)
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "github_api_error"}


async def test_scan_no_manifest_found(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(manifest=None)
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "no_manifest_found"}


async def test_scan_invalid_manifest(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(manifest_body="this is not json")
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "invalid_manifest"}


async def test_scan_manifest_too_large(client, monkeypatch) -> None:
    oversized = {"dependencies": {f"pkg-{i}": "1.0.0" for i in range(201)}}
    gh_handler, _ = make_github_handler(manifest_body=json.dumps(oversized))
    _patch_clients(monkeypatch, github=httpx.MockTransport(gh_handler))
    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})
    assert response.status_code == 200
    assert response.json() == {"status": "error", "reason": "manifest_too_large"}


# ---------------------------------------------------------------------------
# Degradation — OSV down still yields a completed scan with IOC findings
# ---------------------------------------------------------------------------


async def test_scan_osv_unavailable_degrades_gracefully(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4", "lodash": "^4.17.21"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    osv_handler, _ = make_osv_handler(
        fail=httpx.ConnectTimeout("osv down", request=None)
    )
    groq_content = json.dumps(
        {
            "findings": [
                {
                    "package": "axios",
                    "explanation": "Exfiltration.",
                    "severity": "critical",
                    "safe_version": "0.30.5",
                }
            ]
        }
    )
    groq_handler, _ = make_groq_handler(content=groq_content)
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["overall"] == "issues_found"
    assert body["osv_unavailable"] is True
    # The IOC hit survives; the OSV-only dep is dropped from the report.
    assert [f["package"] for f in body["findings"]] == ["axios"]


# ---------------------------------------------------------------------------
# LLM failure modes — structured fallback, never a crash
# ---------------------------------------------------------------------------


async def test_scan_llm_malformed_json_falls_back(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    groq_handler, _ = make_groq_handler(content="this is not json at all")
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    finding = body["findings"][0]
    # Explanation defaults to the campaign string; no safe version → no diff.
    assert "Axios" in finding["explanation"]
    assert "safe_version" not in finding
    assert "fix_diff" not in finding


async def test_scan_llm_server_error_falls_back(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    groq_handler, _ = make_groq_handler(status=503)
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["findings"][0]["package"] == "axios"


# ---------------------------------------------------------------------------
# Fenced JSON — Groq wraps the answer in ```json fences + prose; the
# LLM prose must still be used instead of the structured fallback.
# ---------------------------------------------------------------------------


async def test_scan_llm_fenced_json_uses_prose(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    groq_content = (
        "Here is the triage:\n\n```json\n"
        + json.dumps(
            {
                "findings": [
                    {
                        "package": "axios",
                        "explanation": "Fenced explanation works.",
                        "severity": "critical",
                        "safe_version": "0.30.5",
                    }
                ]
            }
        )
        + "\n```\nHope this helps."
    )
    groq_handler, _ = make_groq_handler(content=groq_content)
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["explanation"] == "Fenced explanation works."
    assert finding["safe_version"] == "0.30.5"
    assert finding["fix_diff"]["manifest_line_after"] == '"axios": "^0.30.5"'


# ---------------------------------------------------------------------------
# Junk safe_version — "Not Provided" must not leak into fix_diff.
# ---------------------------------------------------------------------------


async def test_scan_llm_not_provided_safe_version_omits_diff(client, monkeypatch) -> None:
    github_body = '{"dependencies": {"axios": "^0.30.4"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    groq_content = json.dumps(
        {
            "findings": [
                {
                    "package": "axios",
                    "explanation": "Prose kept even when no fix is known.",
                    "severity": "critical",
                    "safe_version": "Not Provided",
                }
            ]
        }
    )
    groq_handler, _ = make_groq_handler(content=groq_content)
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["explanation"] == "Prose kept even when no fix is known."
    assert "safe_version" not in finding
    assert "fix_diff" not in finding

# ---------------------------------------------------------------------------
# OSV findings + requirements.txt unpinned note + manifest preference
# ---------------------------------------------------------------------------


async def test_scan_osv_finding_with_fix_diff(client, monkeypatch) -> None:
    # mistralai 2.4.5 is NOT in the curated IOC (only 2.4.6 is), so it goes
    # to OSV, whose recorded GHSA fixture resolves to a critical finding.
    github_body = '{"dependencies": {"mistralai": "^2.4.5"}}'
    gh_handler, _ = make_github_handler(manifest_body=github_body)
    osv_handler, _ = make_osv_handler(
        batch={"results": [{"vulns": [{"id": "GHSA-wx9m-wx4f-4cmg"}]}]}
    )
    groq_content = json.dumps(
        {
            "findings": [
                {
                    "package": "mistralai",
                    "explanation": "Dropper exfiltrates credentials.",
                    "severity": "critical",
                    "safe_version": "2.4.7",
                }
            ]
        }
    )
    groq_handler, _ = make_groq_handler(content=groq_content)
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_handler),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["source"] == "osv"
    assert finding["advisory_id"] == "GHSA-wx9m-wx4f-4cmg"
    assert finding["severity"] == "critical"
    assert finding["fix_diff"]["manifest_line_after"] == '"mistralai": "^2.4.7"'


async def test_scan_requirements_txt_unpinned_note(client, monkeypatch) -> None:
    body = (
        "flask==3.0.0\n"
        "requests>=2.31.0\n"
        "celery\n"  # unpinned → surfaced, never silently dropped
        "boto3~=1.34.0\n"
        "# a comment\n"
    )
    gh_handler, _ = make_github_handler(manifest="requirements.txt", manifest_body=body)
    osv_handler, _ = make_osv_handler(batch={"results": []})
    groq_boom = _boom("groq must not be called")
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_boom),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    body = response.json()
    assert body["manifest_found"] == "requirements.txt"
    assert body["overall"] == "clean"
    # Only == and >= count as pinned; ~= is a range spec → unpinned.
    assert body["unpinned"] == ["celery", "boto3"]


async def test_scan_prefers_package_json_when_both_present(client, monkeypatch) -> None:
    gh_handler, _ = make_github_handler(
        manifest="package.json",
        extra_files=("requirements.txt",),
        manifest_body='{"dependencies": {"lodash": "^4.17.21"}}',
    )
    osv_handler, _ = make_osv_handler(batch={"results": [{"vulns": []}]})
    groq_boom = _boom("groq must not be called")
    _patch_clients(
        monkeypatch,
        github=httpx.MockTransport(gh_handler),
        osv=httpx.MockTransport(osv_handler),
        groq=httpx.MockTransport(groq_boom),
    )

    response = await client.post(SCAN_URL, json={"repo_url": "https://github.com/psf/requests"})

    assert response.status_code == 200
    assert response.json()["manifest_found"] == "package.json"
