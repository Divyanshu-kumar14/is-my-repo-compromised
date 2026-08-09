"""Pydantic request/response models for the scan API.

Phase 2 defines the request model and the error payload contract. The full
success envelope is added in Phase 5.
"""

from typing import Literal

from pydantic import BaseModel


class ScanRequest(BaseModel):
    """Body of POST /api/scan."""

    repo_url: str


class ErrorResponse(BaseModel):
    """HTTP 200 error wrapper — every expected failure uses this shape.

    `reason` is one of: invalid_url, repo_not_found, no_manifest_found,
    manifest_too_large, rate_limited, invalid_manifest, github_api_error.
    """

    status: Literal["error"] = "error"
    reason: str
    retry_after_seconds: int | None = None
