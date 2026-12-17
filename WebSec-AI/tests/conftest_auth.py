"""Shared auth helpers for API tests."""

from __future__ import annotations

ADMIN_TOKEN = "test-admin-token-websec"
VIEWER_TOKEN = "test-viewer-token-websec"
ANALYST_TOKEN = "test-analyst-token-websec"
RESEARCHER_TOKEN = "test-researcher-token-websec"

TOKEN_MAP_JSON = (
    '{"%s":"admin","%s":"viewer","%s":"analyst","%s":"researcher"}'
    % (ADMIN_TOKEN, VIEWER_TOKEN, ANALYST_TOKEN, RESEARCHER_TOKEN)
)


def auth_header(token: str = ADMIN_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
