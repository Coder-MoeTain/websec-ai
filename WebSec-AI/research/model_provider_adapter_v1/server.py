"""Optional FastAPI router for the OpenAI-compatible adapter. Local-only.

Not mounted by default. Build it with an adapter and include it on an app you
serve on 127.0.0.1 ONLY. FastAPI is imported lazily so the package has no hard
web dependency.
"""

from __future__ import annotations

from typing import Any

from research.model_provider_adapter_v1.adapter import ChatCompletionAdapter


def build_router(adapter: ChatCompletionAdapter):  # noqa: ANN201 - APIRouter
    from fastapi import APIRouter  # noqa: PLC0415
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    router = APIRouter(tags=["model-provider"])

    @router.post("/v1/chat/completions")
    def chat_completions(body: dict[str, Any]) -> Any:
        result = adapter.complete(body)
        if "error" in result:
            status = 400 if result["error"].get("type") == "invalid_request_error" else 503
            return JSONResponse(result, status_code=status)
        return result

    return router


def include_model_provider_routes(app: Any, adapter: ChatCompletionAdapter) -> None:
    """Attach the adapter router to a FastAPI app. Serve on 127.0.0.1 only."""
    app.include_router(build_router(adapter))
