"""Vercel Python serverless entrypoint exposing CloudKavach's FastAPI ASGI app."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse

_BACKEND_DIR = str(Path(__file__).resolve().parents[1] / "backend")
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

logger = logging.getLogger("cloudkavach.vercel")

try:
    from app.main import app  # noqa: E402
except Exception as exc:  # noqa: BLE001 - surface configuration issues cleanly without leaking secrets
    logger.exception("CloudKavach API failed to initialize on Vercel: %s", exc.__class__.__name__)
    _startup_error = f"{exc.__class__.__name__}: {exc}"

    app = FastAPI(title="CloudKavach API (Configuration Required)")

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    def _misconfigured(full_path: str) -> JSONResponse:  # noqa: ARG001
        return JSONResponse(
            status_code=503,
            content={
                "status": "misconfigured",
                "detail": (
                    "CloudKavach backend could not start. Set DATABASE_URL (PostgreSQL) and "
                    "SECRET_KEY (>=32 chars) in Vercel Environment Variables."
                ),
                "error_type": _startup_error.split(":", 1)[0],
            },
        )
