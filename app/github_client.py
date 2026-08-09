"""GitHub data layer: URL parsing, repo metadata, contents listing, raw fetch.

Turns a repo URL into owner/repo, default branch, commit SHA, and raw manifest
content. Every failure is raised as a structured `GithubError` carrying a
machine-readable `reason` — no raw httpx exceptions leak past this module.
Phase 5 maps these reasons into the HTTP 200 error payload.
"""

import re
from dataclasses import dataclass
from urllib.parse import quote, urlparse

import httpx

from app.config import GITHUB_TOKEN

API_BASE = "https://api.github.com"
RAW_BASE = "https://raw.githubusercontent.com"
MAX_RAW_MANIFEST_BYTES = 2 * 1024 * 1024  # ~2 MB raw-fetch guard

# Structured error reasons (shared constants so later phases can't typo them).
REASON_INVALID_URL = "invalid_url"
REASON_REPO_NOT_FOUND = "repo_not_found"
REASON_RATE_LIMITED = "rate_limited"
REASON_MANIFEST_TOO_LARGE = "manifest_too_large"
REASON_GITHUB_API_ERROR = "github_api_error"

_DEFAULT_RETRY_AFTER_SECONDS = 60

# GitHub owner/repo segments: alphanumeric start, alphanumeric end,
# with letters/digits/_/./- allowed in between (trailing `.` or `-` is invalid).
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")


class GithubError(Exception):
    """Structured error with a machine-readable reason, never a raw exception."""

    def __init__(self, reason: str, *, retry_after_seconds: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds


@dataclass
class RepoInfo:
    default_branch: str
    commit_sha: str


def parse_github_url(url: str) -> tuple[str, str] | None:
    """Parse a repo URL into `(owner, repo)`, or None if it is not a valid
    `https://github.com/{owner}/{repo}` URL.

    Accepts an optional trailing slash and an optional `.git` suffix. Rejects
    other hosts, non-https schemes, query strings, fragments, and paths with
    more or fewer than two segments (e.g. `/owner/repo/tree/main`).
    """
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return None

    if parsed.scheme != "https":
        return None
    if (parsed.hostname or "").lower() != "github.com":
        return None
    if parsed.query or parsed.fragment:
        return None

    segments = [segment for segment in parsed.path.split("/") if segment]
    if len(segments) != 2:
        return None

    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not _SAFE_SEGMENT_RE.fullmatch(owner) or not _SAFE_SEGMENT_RE.fullmatch(repo):
        return None
    return owner, repo


class GithubClient:
    """Async client for the GitHub REST API and raw content fetches."""

    def __init__(
        self,
        token: str = GITHUB_TOKEN,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = httpx.AsyncClient(
            timeout=timeout, headers=headers, transport=transport
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "GithubClient":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def get_repo_info(self, owner: str, repo: str) -> RepoInfo:
        """Resolve default branch and current commit SHA for a repo."""
        default_branch = await self._get_default_branch(owner, repo)
        commit_sha = await self.get_commit_sha(owner, repo, default_branch)
        return RepoInfo(default_branch=default_branch, commit_sha=commit_sha)

    async def _get_default_branch(self, owner: str, repo: str) -> str:
        response = await self._request("GET", f"{API_BASE}/repos/{owner}/{repo}")
        default_branch = response.json().get("default_branch")
        if not default_branch:
            raise GithubError(REASON_GITHUB_API_ERROR)
        return default_branch

    async def get_commit_sha(self, owner: str, repo: str, branch: str) -> str:
        """Resolve the branch tip commit SHA — the cache key input (Phase 5)."""
        url = f"{API_BASE}/repos/{owner}/{repo}/commits/{quote(branch)}"
        response = await self._request("GET", url)
        commit_sha = response.json().get("sha")
        if not commit_sha:
            raise GithubError(REASON_GITHUB_API_ERROR)
        return commit_sha

    async def list_root_files(self, owner: str, repo: str, branch: str) -> list[str]:
        """List file names in the repo root (top-level entries only)."""
        url = f"{API_BASE}/repos/{owner}/{repo}/contents/?ref={quote(branch)}"
        response = await self._request("GET", url)
        entries = response.json()
        if not isinstance(entries, list):
            raise GithubError(REASON_GITHUB_API_ERROR)
        return [entry["name"] for entry in entries if entry.get("type") == "file"]

    async def fetch_raw(self, owner: str, repo: str, branch: str, filename: str) -> str:
        """Fetch a root-level file's raw content (unauthenticated, unmetered).

        Raises `manifest_too_large` when the content exceeds the 2 MB guard.
        """
        url = f"{RAW_BASE}/{quote(owner)}/{quote(repo)}/{quote(branch)}/{quote(filename)}"
        try:
            response = await self._client.get(url)
        except httpx.HTTPError as exc:
            raise GithubError(REASON_GITHUB_API_ERROR) from exc

        if response.status_code != 200:
            raise GithubError(REASON_GITHUB_API_ERROR)

        content = response.content
        if len(content) > MAX_RAW_MANIFEST_BYTES:
            raise GithubError(REASON_MANIFEST_TOO_LARGE)
        # errors="replace": a manifest in latin-1 still yields text instead of a crash.
        return content.decode("utf-8", errors="replace")

    async def _request(self, method: str, url: str) -> httpx.Response:
        """Perform an authed API call, mapping statuses to structured reasons."""
        try:
            response = await self._client.request(method, url)
        except httpx.HTTPError as exc:
            raise GithubError(REASON_GITHUB_API_ERROR) from exc

        if response.status_code == 404:
            raise GithubError(REASON_REPO_NOT_FOUND)
        if response.status_code in (403, 429):
            retry_after = response.headers.get("Retry-After", "")
            seconds = int(retry_after) if retry_after.isdigit() else _DEFAULT_RETRY_AFTER_SECONDS
            raise GithubError(REASON_RATE_LIMITED, retry_after_seconds=seconds)
        if response.status_code != 200:
            raise GithubError(REASON_GITHUB_API_ERROR)
        return response
