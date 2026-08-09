"""Is My Repo Compromised — FastAPI entrypoint.

Phase 1: runnable skeleton with a /health probe. Refuses to start when
required secrets are missing.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import CORS_ORIGIN, validate_required_env

validate_required_env()

app = FastAPI(title="Is My Repo Compromised")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[CORS_ORIGIN],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
