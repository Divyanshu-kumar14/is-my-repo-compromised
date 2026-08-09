"""Deterministic manifest fix diff — computed in the backend, never by the LLM.

Phase 5: given a dependency's original manifest line, its normalized version,
and a safe version, produce the before/after line pair. Only the version
substring is replaced, so the original prefix is preserved verbatim
(``^1.8.2`` → ``^1.8.3``, ``requests==2.31.0`` → ``requests==2.32.0``).

A missing/empty ``safe_version`` returns None — callers omit ``fix_diff`` for
that finding rather than emitting a broken diff.
"""


def build_fix_diff(
    manifest_line: str,
    normalized_version: str,
    safe_version: str | None,
) -> dict[str, str] | None:
    """Build the before/after diff for one manifest line.

    Args:
        manifest_line: The original manifest line (e.g. ``"axios": "^1.8.2"``
            or ``requests==2.31.0``).
        normalized_version: The installed version with prefixes stripped
            (``1.8.2``, ``2.31.0``).
        safe_version: The version to upgrade to. None/empty → no diff.

    Returns:
        ``{"manifest_line_before": ..., "manifest_line_after": ...}`` or None
        when ``safe_version`` is missing/empty or the normalized version does
        not appear in the line.
    """
    if not safe_version:
        return None
    # Defense in depth: the LLM layer already maps junk placeholders
    # ("Not Provided", "N/A") to empty, but never emit a diff for a
    # non-version token even if one slips through (e.g. "^Not Provided").
    # A version must contain a digit and only version characters.
    if not any(ch.isdigit() for ch in safe_version):
        return None
    if not all(ch.isalnum() or ch in ".+-" for ch in safe_version):
        return None
    if not normalized_version or normalized_version not in manifest_line:
        return None
    # Defense in depth: the LLM layer already maps junk placeholders
    # ("Not Provided", "N/A") to empty, but never emit a diff for a
    # non-version token even if one slips through (e.g. "^Not Provided").
    if not safe_version[0].isdigit() and not safe_version[0].isalpha():
        return None
    if any(ch.isspace() for ch in safe_version):
        return None
    if not normalized_version or normalized_version not in manifest_line:
        return None
    if not normalized_version or normalized_version not in manifest_line:
        return None

    # Rightmost occurrence: the version sits at the end of the line, and a
    # package name could in theory contain the version string as a prefix.
    index = manifest_line.rfind(normalized_version)
    manifest_line_after = (
        manifest_line[:index]
        + safe_version
        + manifest_line[index + len(normalized_version):]
    )
    return {
        "manifest_line_before": manifest_line,
        "manifest_line_after": manifest_line_after,
    }
