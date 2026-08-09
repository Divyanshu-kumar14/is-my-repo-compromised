"""Phase 2 tests: URL parsing (pure) + GitHub API error mapping (mocked)."""

import pytest
import httpx

from app.github_client import (
    GithubClient,
    GithubError,
    RepoInfo,
    MAX_RAW_MANIFEST_BYTES,
    REASON_GITHUB_API_ERROR,
    REASON_MANIFEST_TOO_LARGE,
    REASON_RATE_LIMITED,
    REASON_REPO_NOT_FOUND,
    parse_github_url,
)


# ---------------------------------------------------------------------------
# URL parsing — pure function, no network
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/psf/requests", ("psf", "requests")),
        ("https://github.com/psf/requests/", ("psf", "requests")),  # trailing slash
        ("https://github.com/psf/requests.git", ("psf", "requests")),  # .git suffix
        ("https://github.com/psf/requests.git/", ("psf", "requests")),
        ("https://GitHub.com/psf/requests", ("psf", "requests")),  # host case-insensitive
        ("  https://github.com/o/r  ", ("o", "r")),  # surrounding whitespace
        ("https://github.com/octocat/hello-world", ("octocat", "hello-world")),
    ],
)
def test_parse_github_url_valid(url: str, expected: tuple[str, str]) -> None:
    assert parse_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "",  # empty
        "not a url",  # not even a URL
        "http://github.com/psf/requests",  # non-https scheme
        "https://gitlab.com/psf/requests",  # wrong host
        "https://github.com/psf/requests/tree/main",  # too many segments
        "https://github.com/psf",  # too few segments
        "https://github.com/",  # no path at all
        "https://github.com",  # no path at all
        "https://github.com/psf/requests?tab=readme",  # query string
        "https://github.com/psf/requests#readme",  # fragment
        "https://github.com/psf/repo..",  # unsafe segment chars (trailing dots)
        "ssh://git@github.com/psf/requests",  # ssh scheme
    ],
)
def test_parse_github_url_invalid(url: str) -> None:
    assert parse_github_url(url) is None


# ---------------------------------------------------------------------------
# GitHub API — error mapping with a mocked transport
# ---------------------------------------------------------------------------

def _client(handler: httpx.MockTransport) -> GithubClient:
    return GithubClient(token="test-token", transport=handler)


async def test_get_repo_info_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        if request.url.path == "/repos/psf/requests":
            return httpx.Response(200, json={"default_branch": "main"})
        if request.url.path == "/repos/psf/requests/commits/main":
            return httpx.Response(200, json={"sha": "abc123"})
        return httpx.Response(404)

    client = _client(httpx.MockTransport(handler))
    info = await client.get_repo_info("psf", "requests")
    assert info == RepoInfo(default_branch="main", commit_sha="abc123")


async def test_repo_metadata_404_maps_to_repo_not_found() -> None:
    client = _client(httpx.MockTransport(lambda _: httpx.Response(404, json={})))
    with pytest.raises(GithubError) as exc:
        await client.get_repo_info("this-repo-does-not-exist-xyz", "also-no")
    assert exc.value.reason == REASON_REPO_NOT_FOUND
    assert exc.value.retry_after_seconds is None


async def test_rate_limited_403_uses_retry_after_header() -> None:
    headers = {"Retry-After": "120"}
    client = _client(
        httpx.MockTransport(lambda _: httpx.Response(403, json={}, headers=headers))
    )
    with pytest.raises(GithubError) as exc:
        await client.get_repo_info("psf", "requests")
    assert exc.value.reason == REASON_RATE_LIMITED
    assert exc.value.retry_after_seconds == 120


async def test_rate_limited_429_defaults_to_60() -> None:
    client = _client(httpx.MockTransport(lambda _: httpx.Response(429, json={})))
    with pytest.raises(GithubError) as exc:
        await client.get_repo_info("psf", "requests")
    assert exc.value.reason == REASON_RATE_LIMITED
    assert exc.value.retry_after_seconds == 60


async def test_server_error_maps_to_github_api_error() -> None:
    client = _client(httpx.MockTransport(lambda _: httpx.Response(500, json={})))
    with pytest.raises(GithubError) as exc:
        await client.get_commit_sha("psf", "requests", "main")
    assert exc.value.reason == REASON_GITHUB_API_ERROR


async def test_timeout_maps_to_github_api_error() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("simulated timeout")

    client = _client(httpx.MockTransport(handler))
    with pytest.raises(GithubError) as exc:
        await client.get_repo_info("psf", "requests")
    assert exc.value.reason == REASON_GITHUB_API_ERROR


async def test_list_root_files_filters_out_directories() -> None:
    payload = [
        {"name": "package.json", "type": "file"},
        {"name": "src", "type": "dir"},
        {"name": "requirements.txt", "type": "file"},
        {"name": ".gitignore", "type": "file"},
    ]
    client = _client(httpx.MockTransport(lambda _: httpx.Response(200, json=payload)))

    files = await client.list_root_files("psf", "requests", "main")
    assert files == ["package.json", "requirements.txt", ".gitignore"]


async def test_fetch_raw_success() -> None:
    body = '{"dependencies": {"axios": "^1.8.2"}}'
    client = _client(httpx.MockTransport(lambda _: httpx.Response(200, content=body)))

    text = await client.fetch_raw("psf", "requests", "main", "package.json")
    assert text == body


async def test_fetch_raw_over_size_guard_maps_to_manifest_too_large() -> None:
    oversized = b"x" * (MAX_RAW_MANIFEST_BYTES + 1)
    client = _client(httpx.MockTransport(lambda _: httpx.Response(200, content=oversized)))

    with pytest.raises(GithubError) as exc:
        await client.fetch_raw("psf", "requests", "main", "requirements.txt")
    assert exc.value.reason == REASON_MANIFEST_TOO_LARGE


async def test_fetch_raw_non_200_maps_to_github_api_error() -> None:
    client = _client(httpx.MockTransport(lambda _: httpx.Response(404)))
    with pytest.raises(GithubError) as exc:
        await client.fetch_raw("psf", "requests", "main", "package.json")
    assert exc.value.reason == REASON_GITHUB_API_ERROR
