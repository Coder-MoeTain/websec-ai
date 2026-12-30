"""Minimal OpenAI chat-completions request/response shapes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChatMessage:
    role: str
    content: str

    def to_dict(self) -> dict[str, Any]:
        return {"role": self.role, "content": self.content}


@dataclass(frozen=True)
class ChatCompletionRequest:
    model: str
    messages: tuple[ChatMessage, ...]
    temperature: float = 1.0
    max_tokens: int | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "ChatCompletionRequest":
        if not isinstance(data, dict):
            raise ValueError("request must be a JSON object")
        raw_messages = data.get("messages")
        if not isinstance(raw_messages, list) or not raw_messages:
            raise ValueError("messages must be a non-empty list")
        messages = []
        for m in raw_messages:
            if not isinstance(m, dict) or "role" not in m or "content" not in m:
                raise ValueError("each message needs role and content")
            messages.append(ChatMessage(role=str(m["role"]), content=str(m["content"])))
        return ChatCompletionRequest(
            model=str(data.get("model") or "websec-frozen"),
            messages=tuple(messages),
            temperature=float(data.get("temperature", 1.0)),
            max_tokens=(int(data["max_tokens"]) if data.get("max_tokens") is not None else None),
        )

    def to_prompt(self) -> str:
        return "\n".join(f"{m.role}: {m.content}" for m in self.messages)


def build_response(model: str, content: str, *, response_id: str, finish_reason: str = "stop") -> dict[str, Any]:
    return {
        "id": response_id,
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
