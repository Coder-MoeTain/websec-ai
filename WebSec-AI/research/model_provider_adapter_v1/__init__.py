"""Model provider adapter v1 -- OpenAI-compatible shim over the frozen model.

A clean-room, MIT-licensed adapter that lets an OpenAI-compatible client (for
example a local ARTEX worker) call WebSec-AI's existing frozen model through a
standard ``/v1/chat/completions`` shape. No ARTEX source is copied.

It does NOT change the frozen model -- it only translates request/response
shapes and delegates generation to an injected callable. The actual model is
never embedded here; wire it with ``ChatCompletionAdapter(generate=...)``.

Lab/local use only: serve the optional router on 127.0.0.1 exclusively. Binding
it to any non-loopback interface is out of scope and must not be done. Without an
injected ``generate`` the adapter returns a ``model_unavailable`` response
rather than inventing output.
"""

from __future__ import annotations

from research.model_provider_adapter_v1.adapter import (
    ChatCompletionAdapter,
    ModelUnavailable,
)
from research.model_provider_adapter_v1.schema import (
    ChatCompletionRequest,
    ChatMessage,
)

__all__ = [
    "ChatCompletionAdapter",
    "ModelUnavailable",
    "ChatCompletionRequest",
    "ChatMessage",
]
