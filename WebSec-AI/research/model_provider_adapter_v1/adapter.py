"""Translate an OpenAI chat request to the frozen model and back.

Generation is delegated to an injected callable ``generate(prompt, **opts) -> str``.
The frozen model is never embedded here; without a generate callable the adapter
returns a ``model_unavailable`` error response instead of fabricating output.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Callable

from research.model_provider_adapter_v1.schema import ChatCompletionRequest, build_response


class ModelUnavailable(RuntimeError):
    pass


def _response_id(prompt: str) -> str:
    h = hashlib.sha256(f"{prompt}|{time.time()}".encode("utf-8")).hexdigest()[:24]
    return f"chatcmpl-{h}"


class ChatCompletionAdapter:
    def __init__(self, generate: Callable[..., str] | None = None, *, default_model: str = "websec-frozen") -> None:
        self._generate = generate
        self._default_model = default_model

    @property
    def available(self) -> bool:
        return self._generate is not None

    def complete(self, request_data: dict[str, Any]) -> dict[str, Any]:
        """Return an OpenAI-shaped response dict. Never raises for a well-formed
        request; a missing model yields a model_unavailable error object."""
        try:
            request = ChatCompletionRequest.from_dict(request_data)
        except ValueError as exc:
            return {"error": {"type": "invalid_request_error", "message": str(exc)}}

        if self._generate is None:
            return {
                "error": {
                    "type": "model_unavailable",
                    "message": "no model wired; inject ChatCompletionAdapter(generate=...)",
                }
            }

        prompt = request.to_prompt()
        try:
            content = self._generate(
                prompt,
                temperature=request.temperature,
                max_tokens=request.max_tokens,
            )
        except TypeError:
            # generate callable may accept only the prompt
            content = self._generate(prompt)
        except Exception as exc:  # noqa: BLE001
            return {"error": {"type": "generation_error", "message": f"{type(exc).__name__}: {exc}"}}

        return build_response(request.model or self._default_model, str(content), response_id=_response_id(prompt))
