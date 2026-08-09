"""Phase 3 tests: manifest parsing (package.json + requirements.txt)."""

import json
from pathlib import Path

import pytest

from app.manifest_parser import (
    MAX_DEPS,
    REASON_INVALID_MANIFEST,
    REASON_MANIFEST_TOO_LARGE,
    ManifestError,
    normalize_version,
    parse_manifest,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text()


def _dep_by_key(manifest, name: str, raw_version: str):
    return next(d for d in manifest.deps if d.name == name and d.raw_version == raw_version)


# ---------------------------------------------------------------------------
# package.json — mixed prefixes, devDependencies, canonical manifest_line
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name,raw,normalized",
    [
        ("axios", "^1.8.2", "1.8.2"),
        ("lodash", "~4.17.21", "4.17.21"),
        ("express", ">=4.18.0", "4.18.0"),
        ("react", "18.2.0", "18.2.0"),  # no prefix
        ("typescript", "=5.3.3", "5.3.3"),
        ("webpack", "<5.0.0", "5.0.0"),
    ],
)
def test_package_json_mixed_prefixes_raw_vs_normalized(name: str, raw: str, normalized: str) -> None:
    manifest = parse_manifest("package.json", _fixture("package_mixed.json"))
    dep = _dep_by_key(manifest, name, raw)
    assert dep.raw_version == raw  # exact string kept for fix_diff
    assert dep.normalized_version == normalized
    assert dep.ecosystem == "npm"


@pytest.mark.parametrize(
    "name,raw,line",
    [
        ("axios", "^1.8.2", '"axios": "^1.8.2"'),
        ("react", "18.2.0", '"react": "18.2.0"'),
        ("prettier", ">=3.2.0", '"prettier": ">=3.2.0"'),
    ],
)
def test_package_json_canonical_manifest_line(name: str, raw: str, line: str) -> None:
    manifest = parse_manifest("package.json", _fixture("package_mixed.json"))
    dep = _dep_by_key(manifest, name, raw)
    assert dep.manifest_line == line
    assert dep.manifest_line == f"{json.dumps(name)}: {json.dumps(raw)}"


def test_package_json_dev_dependencies_included() -> None:
    manifest = parse_manifest("package.json", _fixture("package_mixed.json"))
    names = [d.name for d in manifest.deps]
    # 6 deps + 4 devDeps; duplicate name across sections kept as two entries
    assert len(manifest.deps) == 10
    assert names.count("typescript") == 2
    assert names[:6] == ["axios", "lodash", "express", "react", "typescript", "webpack"]
    assert names[6:] == ["jest", "eslint", "prettier", "typescript"]
    assert manifest.unpinned == []
    assert manifest.manifest_kind == "package.json"


@pytest.mark.parametrize(
    "version",
    [
        "*",  # wildcard
        "",  # empty string
        "latest",
        1,  # non-string
        None,  # non-string
        True,  # non-string
    ],
)
def test_package_json_unpinned_versions(version) -> None:
    content = json.dumps({"dependencies": {"foo": version}})
    manifest = parse_manifest("package.json", content)
    assert manifest.deps == []
    assert manifest.unpinned == ["foo"]


# ---------------------------------------------------------------------------
# requirements.txt — pinned, unpinned, comments, markers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name,raw_version",
    [
        ("requests", "2.31.0"),  # == pin
        ("flask", "2.0.0"),  # >= pin
        ("pandas", "2.0.3"),  # == pin with env marker
        ("pytest", "7.0.0"),  # >= pin with marker + trailing comment
    ],
)
def test_requirements_pinned_lines(name: str, raw_version: str) -> None:
    manifest = parse_manifest("requirements.txt", _fixture("requirements_sample.txt"))
    dep = _dep_by_key(manifest, name, raw_version)
    assert dep.ecosystem == "pypi"
    assert dep.raw_version == raw_version
    assert dep.normalized_version == raw_version


def test_requirements_unpinned_collected_not_dropped() -> None:
    manifest = parse_manifest("requirements.txt", _fixture("requirements_sample.txt"))
    # bare names + `~=` range land in unpinned; git/-e lines never appear
    assert manifest.unpinned == ["numpy", "django", "matplotlib"]


def test_requirements_comments_and_blank_lines_skipped() -> None:
    content = "# leading comment\n\n   \nrequests==2.31.0\n# trailing comment\n"
    manifest = parse_manifest("requirements.txt", content)
    assert [d.name for d in manifest.deps] == ["requests"]
    assert manifest.unpinned == []


@pytest.mark.parametrize(
    "line,name,raw_version",
    [
        ('pandas==2.0.3 ; python_version >= "3.8"', "pandas", "2.0.3"),
        ('pytest>=7.0.0 ; python_version >= "3.8"  # for testing', "pytest", "7.0.0"),
    ],
)
def test_requirements_marker_and_comment_full_manifest_line_preserved(
    line: str, name: str, raw_version: str
) -> None:
    manifest = parse_manifest("requirements.txt", line)
    dep = manifest.deps[0]
    assert dep.name == name
    assert dep.raw_version == raw_version
    assert dep.manifest_line == line  # full original line, marker + comment intact


@pytest.mark.parametrize(
    "line",
    [
        "git+https://github.com/user/repo.git",  # git URL, not a dep
        "-e ./local_package",  # editable install flag
        "-r requirements-dev.txt",  # include flag
    ],
)
def test_requirements_flag_and_git_lines_ignored(line: str) -> None:
    manifest = parse_manifest("requirements.txt", line)
    assert manifest.deps == []
    assert manifest.unpinned == []


def test_unpinned_deduplicated_and_order_preserved() -> None:
    content = "zeta\nalpha\nzeta\nbeta\n"
    manifest = parse_manifest("requirements.txt", content)
    assert manifest.unpinned == ["zeta", "alpha", "beta"]


# ---------------------------------------------------------------------------
# normalize_version — prefix stripping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "raw,expected",
    [
        ("^1.8.2", "1.8.2"),
        ("~4.17.21", "4.17.21"),
        (">=4.18.0", "4.18.0"),
        (">5.0.0", "5.0.0"),
        ("<5.0.0", "5.0.0"),
        ("=5.3.3", "5.3.3"),
        ("==2.0", "2.0"),
        ("1.0.0", "1.0.0"),  # no prefix, verbatim
        ("", ""),  # empty stays empty
        (">=2.0.0-rc.1", "2.0.0-rc.1"),  # rest kept verbatim
    ],
)
def test_normalize_version(raw: str, expected: str) -> None:
    assert normalize_version(raw) == expected


# ---------------------------------------------------------------------------
# Caps & errors
# ---------------------------------------------------------------------------

def test_201_deps_raises_manifest_too_large() -> None:
    deps = {f"pkg-{i}": "1.0.0" for i in range(MAX_DEPS + 1)}
    content = json.dumps({"dependencies": deps})
    with pytest.raises(ManifestError) as exc:
        parse_manifest("package.json", content)
    assert exc.value.reason == REASON_MANIFEST_TOO_LARGE


def test_200_deps_is_allowed() -> None:
    deps = {f"pkg-{i}": "1.0.0" for i in range(MAX_DEPS)}
    manifest = parse_manifest("package.json", json.dumps({"dependencies": deps}))
    assert len(manifest.deps) == MAX_DEPS


def test_cap_counts_dependencies_and_dev_dependencies_combined() -> None:
    content = json.dumps(
        {
            "dependencies": {f"pkg-{i}": "1.0.0" for i in range(150)},
            "devDependencies": {f"dev-{i}": "1.0.0" for i in range(51)},  # 201 total
        }
    )
    with pytest.raises(ManifestError) as exc:
        parse_manifest("package.json", content)
    assert exc.value.reason == REASON_MANIFEST_TOO_LARGE


def test_requirements_over_cap_raises_manifest_too_large() -> None:
    content = "\n".join(f"pkg-{i}==1.0.0" for i in range(MAX_DEPS + 1))
    with pytest.raises(ManifestError) as exc:
        parse_manifest("requirements.txt", content)
    assert exc.value.reason == REASON_MANIFEST_TOO_LARGE


@pytest.mark.parametrize(
    "content",
    [
        '{"dependencies": {',  # truncated JSON
        "not json at all",
        "[1, 2, 3]",  # valid JSON but not an object
        '{"dependencies": "nope"}',  # section is not a dict
    ],
)
def test_invalid_package_json_raises_invalid_manifest(content: str) -> None:
    with pytest.raises(ManifestError) as exc:
        parse_manifest("package.json", content)
    assert exc.value.reason == REASON_INVALID_MANIFEST


def test_unknown_manifest_filename_raises_invalid_manifest() -> None:
    with pytest.raises(ManifestError) as exc:
        parse_manifest("poetry.lock", "")
    assert exc.value.reason == REASON_INVALID_MANIFEST
