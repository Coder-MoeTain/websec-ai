"""FastAPI research console application."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from src.web.api import router as api_router
from src.web.health import router as health_router
from src.web.middleware import RequestContextMiddleware, RateLimitMiddleware, cors_origins
from src.web.passive_api import router as passive_router

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(WEB_DIR / "templates"))


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # Never auto-start training. Only reconcile abandoned/running markers.
        from src.web.jobs import recover_train_state
        from src.web.logging_utils import configure_logging

        configure_logging()
        recover_train_state()
        yield

    app = FastAPI(title="WebSec-AI Research Console", version="1.2.0", lifespan=lifespan)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(RateLimitMiddleware)

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        detail = exc.detail
        if isinstance(detail, dict):
            body = {**detail}
            body.setdefault("request_id", request_id)
        else:
            body = {"error": "http_error", "message": "Request failed.", "request_id": request_id}
        return JSONResponse(status_code=exc.status_code, content={"detail": body}, headers=dict(exc.headers or {}))

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        from src.web.logging_utils import configure_logging

        request_id = getattr(request.state, "request_id", None)
        configure_logging().exception("unhandled error", extra={"request_id": request_id})
        return JSONResponse(
            status_code=500,
            content={"detail": {"error": "internal_error", "message": "Request failed.", "request_id": request_id}},
        )
    origins = cors_origins()
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )

    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")
    app.include_router(health_router)
    app.include_router(api_router)
    app.include_router(passive_router)
    # C8 (ARTEX-integration): mount read-only hardening API + panel on the main console.
    try:
        from src.web.hardening_api import include_hardening_routes
        include_hardening_routes(app)
        from research.lab_assessment_v1.api import include_assessment_routes
        include_assessment_routes(app)
        from src.web.artex_api import include_artex_routes
        include_artex_routes(app)
    except Exception:  # optional surface; never block the console from starting
        from src.web.logging_utils import configure_logging

        configure_logging().exception("hardening api mount skipped")

    # Additive Phase 8 Command Center SPA (built assets under static/command_center).
    # Mount the full dist with html=True so /command-center/ serves index.html and
    # /command-center/assets/* serves real JS/CSS (a catch-all HTML route would blank the page).
    cc_dist = WEB_DIR / "static" / "command_center"
    if (cc_dist / "index.html").exists():
        app.mount(
            "/command-center",
            StaticFiles(directory=str(cc_dist), html=True),
            name="command-center",
        )

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request,
            "index.html",
            {
                "brand": "WebSec-AI",
                "tagline": "Research console for dataset readiness, Qwen SFT training, evaluation, and authorized assessment.",
            },
        )

    return app


app = create_app()
