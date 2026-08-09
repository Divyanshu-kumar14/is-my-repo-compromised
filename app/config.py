"""Environment configuration with fail-fast validation.

Reads required secrets from the environment at import time. The app must
refuse to start (raise) rather than run half-configured, because a scan
without GitHub or Groq credentials cannot produce a real report.
"""

import os

# Required secrets — the app will not start without them.
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")

# Optional CORS origin for the frontend. "*" in dev is fine; set CORS_ORIGIN
# to the real frontend origin before deploying.
CORS_ORIGIN = os.environ.get("CORS_ORIGIN", "*")

_MISSING = [
    name
    for name, value in (
        ("GITHUB_TOKEN", GITHUB_TOKEN),
        ("GROQ_API_KEY", GROQ_API_KEY),
    )
    if not value.strip()
]


def validate_required_env() -> None:
    """Raise if any required environment variable is missing or empty."""
    if _MISSING:
        raise RuntimeError(
            "Missing required environment variable(s): "
            + ", ".join(_MISSING)
            + ". Set them before starting the server (see .env.example)."
        )
