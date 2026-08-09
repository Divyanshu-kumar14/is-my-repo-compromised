"""Manifest parsing: package.json + requirements.txt → normalized dependency list.

Turns raw manifest text into a structured `ParsedManifest` with typed
`Dependency` objects. Every failure is raised as a structured `ManifestError`
carrying a machine-readable `reason` — no raw exceptions leak past this module.
"""

import json
import re
from dataclasses import dataclass
from typing import Any


MAX_DEPS = 200
REASON_INVALID_MANIFEST = "invalid_manifest"
REASON_MANIFEST_TOO_LARGE = "manifest_too_large"


class ManifestError(Exception):
    """Structured error with a machine-readable reason, never a raw exception."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class Dependency:
    """A single parsed dependency with both raw and normalized versions."""

    name: str
    ecosystem: str
    raw_version: str
    normalized_version: str
    manifest_line: str


@dataclass
class ParsedManifest:
    """Result of parsing a manifest file."""

    deps: list[Dependency]
    unpinned: list[str]
    manifest_kind: str


def normalize_version(raw: str) -> str:
    """Strip leading prefix characters from a version string.

    Removes any leading `^`, `~`, `>`, `=`, `<` characters. Keeps the rest
    of the string verbatim (including any remaining operators like `>=`).

    Args:
        raw: The raw version string (e.g., "^1.8.2", ">=2.0", "1.0.0").

    Returns:
        The version string with leading prefix characters stripped.
    """
    return raw.lstrip("^~>=<")


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    """Remove duplicates from a list while preserving the original order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _parse_package_json(content: str) -> tuple[list[Dependency], list[str]]:
    """Parse a package.json string into dependencies and unpinned names.

    Args:
        content: Raw package.json text.

    Returns:
        A tuple of (dependencies list, unpinned names list).

    Raises:
        ManifestError: If JSON is invalid or structure is wrong.
    """
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ManifestError(REASON_INVALID_MANIFEST) from exc

    if not isinstance(data, dict):
        raise ManifestError(REASON_INVALID_MANIFEST)

    deps: list[Dependency] = []
    unpinned: list[str] = []

    for section_name in ("dependencies", "devDependencies"):
        section = data.get(section_name)
        if section is None:
            continue
        if not isinstance(section, dict):
            raise ManifestError(REASON_INVALID_MANIFEST)

        for name, version in section.items():
            if not isinstance(name, str):
                raise ManifestError(REASON_INVALID_MANIFEST)

            manifest_line = f"{json.dumps(name)}: {json.dumps(version)}"

            if not isinstance(version, str):
                unpinned.append(name)
                continue

            if version in ("", "*", "latest"):
                unpinned.append(name)
                continue

            normalized = normalize_version(version)
            if not normalized:
                unpinned.append(name)
                continue

            deps.append(
                Dependency(
                    name=name,
                    ecosystem="npm",
                    raw_version=version,
                    normalized_version=normalized,
                    manifest_line=manifest_line,
                )
            )

    return deps, _dedupe_preserve_order(unpinned)


def _parse_requirements_txt(content: str) -> tuple[list[Dependency], list[str]]:
    """Parse a requirements.txt string into dependencies and unpinned names.

    Args:
        content: Raw requirements.txt text.

    Returns:
        A tuple of (dependencies list, unpinned names list).
    """
    deps: list[Dependency] = []
    unpinned: list[str] = []

    pinned_re = re.compile(r"^([A-Za-z0-9._-]+)(==|>=)(.+)$")
    name_token_re = re.compile(r"^[A-Za-z0-9._-]+")

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lstrip().startswith("#"):
            continue

        # For matching, strip inline comments and environment markers
        match_part = line.split("#", 1)[0].split(";", 1)[0].strip()

        pinned_match = pinned_re.match(match_part)
        if pinned_match:
            name, operator, version = pinned_match.groups()
            deps.append(
                Dependency(
                    name=name,
                    ecosystem="pypi",
                    raw_version=version,
                    normalized_version=version,
                    manifest_line=line,
                )
            )
            continue

        # Check for a name-like token to add to unpinned
        name_token_match = name_token_re.match(match_part)
        if name_token_match:
            name = name_token_match.group(0)
            # Ignore lines that are just flags like -e, -r, or git URLs
            if not line.startswith("-") and not line.startswith("git+"):
                unpinned.append(name)

    return deps, _dedupe_preserve_order(unpinned)


def parse_manifest(filename: str, content: str) -> ParsedManifest:
    """Parse a manifest file into a structured dependency list.

    Dispatches based on the filename:
    - "package.json" → JSON parser (npm ecosystem)
    - "requirements.txt" → requirements parser (pypi ecosystem)
    - anything else → ManifestError(REASON_INVALID_MANIFEST)

    Args:
        filename: The manifest filename (used for dispatch and manifest_kind).
        content: Raw file content as a string.

    Returns:
        A ParsedManifest with dependencies, unpinned names, and manifest_kind.

    Raises:
        ManifestError: If the manifest is invalid, unsupported, or exceeds
            the 200-dependency cap.
    """
    if filename == "package.json":
        deps, unpinned = _parse_package_json(content)
    elif filename == "requirements.txt":
        deps, unpinned = _parse_requirements_txt(content)
    else:
        raise ManifestError(REASON_INVALID_MANIFEST)

    if len(deps) > MAX_DEPS:
        raise ManifestError(REASON_MANIFEST_TOO_LARGE)

    return ParsedManifest(
        deps=deps,
        unpinned=unpinned,
        manifest_kind=filename,
    )