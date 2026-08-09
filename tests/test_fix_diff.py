"""Phase 5 tests: deterministic fix_diff — prefix preservation, no broken diffs."""

from app.fix_diff import build_fix_diff


def test_caret_prefix_preserved() -> None:
    result = build_fix_diff('"axios": "^1.8.2"', "1.8.2", "1.8.3")
    assert result == {
        "manifest_line_before": '"axios": "^1.8.2"',
        "manifest_line_after": '"axios": "^1.8.3"',
    }


def test_tilde_prefix_preserved() -> None:
    result = build_fix_diff('"lodash": "~4.17.15"', "4.17.15", "4.17.21")
    assert result["manifest_line_after"] == '"lodash": "~4.17.21"'


def test_greater_or_equal_prefix_preserved() -> None:
    result = build_fix_diff('"foo": ">=2.0.0"', "2.0.0", "2.1.0")
    assert result["manifest_line_after"] == '"foo": ">=2.1.0"'


def test_requirements_pinned_equals_preserved() -> None:
    result = build_fix_diff("requests==2.31.0", "2.31.0", "2.32.0")
    assert result == {
        "manifest_line_before": "requests==2.31.0",
        "manifest_line_after": "requests==2.32.0",
    }


def test_missing_safe_version_returns_none() -> None:
    assert build_fix_diff("requests==2.31.0", "2.31.0", "") is None
    assert build_fix_diff("requests==2.31.0", "2.31.0", None) is None


def test_normalized_version_not_in_line_returns_none() -> None:
    assert build_fix_diff("requests==2.31.0", "9.9.9", "2.32.0") is None


def test_before_line_is_original_verbatim() -> None:
    line = '"axios": "^1.8.2"'
    result = build_fix_diff(line, "1.8.2", "1.8.3")
    assert result["manifest_line_before"] == line


def test_junk_safe_version_returns_none() -> None:
    # Junk placeholders must never leak into a diff (e.g. "^Not Provided").
    assert build_fix_diff("requests==2.31.0", "2.31.0", "Not Provided") is None
    assert build_fix_diff("requests==2.31.0", "2.31.0", "N/A") is None
    assert build_fix_diff("requests==2.31.0", "2.31.0", "some version with spaces") is None
