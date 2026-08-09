"""In-process scan cache keyed by resolved commit SHA.

Phase 5: the full final response JSON is cached in a module-level dict with
no TTL — a resolved commit SHA is content-addressed state, so the entry stays
valid until the branch moves. The cache is checked *immediately after* the
commit SHA is resolved and *before* any OSV/Groq calls (see ``app/main.py``),
so a second scan of an unchanged repo makes zero upstream calls.

On a hit the stored copy is returned with ``"cached": true`` mutated onto a
deep copy — the entry itself keeps ``"cached": false`` so the next hit sees
the same "fresh" shape and re-marks it.
"""

from copy import deepcopy
from hashlib import sha256

# key -> full final response JSON (dict). No TTL by design.
_SCAN_CACHE: dict[str, dict] = {}


def cache_key(owner: str, repo: str, commit_sha: str) -> str:
    """Content-address the scan result for a repo at a specific commit."""
    return sha256(f"{owner}/{repo}:{commit_sha}".encode("utf-8")).hexdigest()


def get_cached(key: str) -> dict | None:
    """Return the stored response with ``cached: true``, or None on miss.

    The stored copy is deep-copied before mutation so the cache entry itself
    is never altered by a caller.
    """
    stored = _SCAN_CACHE.get(key)
    if stored is None:
        return None
    response = deepcopy(stored)
    response["cached"] = True
    return response


def set_cached(key: str, response: dict) -> None:
    """Store a scan response. The entry is deep-copied and pinned to
    ``cached: false`` (the true value is stamped per-hit by ``get_cached``)."""
    stored = deepcopy(response)
    stored["cached"] = False
    _SCAN_CACHE[key] = stored


def clear_cache() -> None:
    """Drop all cached responses (test isolation)."""
    _SCAN_CACHE.clear()
