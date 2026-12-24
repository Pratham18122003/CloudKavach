"""FastAPI application entry point for CloudGuard."""

from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.routes import accounts, auth, checks, dashboard, findings, reports, scans
from app.core.config import get_settings
from app.db.session import get_db


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.4.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_origin_regex=r"https://.*\.vercel\.app",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/", tags=["health"])
    def root_status() -> dict[str, str]:
        return {
            "service": "cloudkavach-api",
            "status": "ok",
            "health": "/api/health",
            "docs": "/api/docs",
        }

    api_router = APIRouter(prefix="/api")
    api_router.include_router(auth.router)
    api_router.include_router(accounts.router)
    api_router.include_router(checks.router)
    api_router.include_router(scans.router)
    api_router.include_router(findings.router)
    api_router.include_router(dashboard.router)
    api_router.include_router(reports.router)

    @api_router.get("/health", tags=["health"])
    def health_check(db: Session = Depends(get_db)) -> dict[str, str]:
        try:
            db.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database connectivity check failed.",
            ) from exc
        return {"status": "ok", "service": "cloudkavach-api", "database": "ok"}

    app.include_router(api_router)
    return app


app = create_app()
