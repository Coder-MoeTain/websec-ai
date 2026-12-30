"""Model provider adapter: OpenAI-shaped, delegates to injected model, degrades."""

from __future__ import annotations

import pytest

from research.model_provider_adapter_v1 import ChatCompletionAdapter

_REQ = {
    "model": "websec-frozen",
    "messages": [
        {"role": "system", "content": "you are a lab assistant"},
        {"role": "user", "content": "summarize finding 1"},
    ],
}


def test_delegates_to_generate_and_shapes_response() -> None:
    seen = {}

    def gen(prompt, **opts):
        seen["prompt"] = prompt
        return "FROZEN-MODEL-OUTPUT"

    out = ChatCompletionAdapter(generate=gen).complete(_REQ)
    assert out["object"] == "chat.completion"
    assert out["choices"][0]["message"]["role"] == "assistant"
    assert out["choices"][0]["message"]["content"] == "FROZEN-MODEL-OUTPUT"
    assert out["id"].startswith("chatcmpl-")
    assert "usage" in out
    # prompt carries both messages
    assert "summarize finding 1" in seen["prompt"]
    assert "you are a lab assistant" in seen["prompt"]


def test_model_unavailable_without_generate() -> None:
    out = ChatCompletionAdapter().complete(_REQ)
    assert out["error"]["type"] == "model_unavailable"


def test_invalid_request_empty_messages() -> None:
    out = ChatCompletionAdapter(generate=lambda p, **o: "x").complete({"messages": []})
    assert out["error"]["type"] == "invalid_request_error"


def test_generation_error_is_caught() -> None:
    def boom(prompt, **opts):
        raise RuntimeError("model crashed")

    out = ChatCompletionAdapter(generate=boom).complete(_REQ)
    assert out["error"]["type"] == "generation_error"


def test_generate_accepting_only_prompt() -> None:
    out = ChatCompletionAdapter(generate=lambda prompt: "ONLY-PROMPT").complete(_REQ)
    assert out["choices"][0]["message"]["content"] == "ONLY-PROMPT"


def test_router_returns_openai_shape() -> None:
    fastapi = pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from research.model_provider_adapter_v1.server import include_model_provider_routes

    app = FastAPI()
    include_model_provider_routes(app, ChatCompletionAdapter(generate=lambda p, **o: "ROUTED"))
    client = TestClient(app)
    r = client.post("/v1/chat/completions", json=_REQ)
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "ROUTED"


def test_router_503_when_model_unavailable() -> None:
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from research.model_provider_adapter_v1.server import include_model_provider_routes

    app = FastAPI()
    include_model_provider_routes(app, ChatCompletionAdapter())  # no generate
    client = TestClient(app)
    r = client.post("/v1/chat/completions", json=_REQ)
    assert r.status_code == 503
