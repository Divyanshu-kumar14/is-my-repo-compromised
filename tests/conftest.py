"""Shared pytest fixtures.

``app.main`` calls ``validate_required_env()`` at import time and refuses to
start without GITHUB_TOKEN/GROQ_API_KEY, so the environment is seeded here —
conftest is imported before any test module — with placeholder values. Tests
never hit real upstream APIs (transports are always mocked).
"""

import os

import pytest

from app.cache import clear_cache

os.environ.setdefault("GITHUB_TOKEN", "test-token")
os.environ.setdefault("GROQ_API_KEY", "test-groq-key")


@pytest.fixture(autouse=True)
def _isolated_cache():
    """Drop cached scan responses between tests (module-level dict cache)."""
    clear_cache()
    yield
    clear_cache()
