"""Task 8.3 authorization boundary — fail closed. Not LLM-granted."""

from research.authorization_v1.boundary import (
    AuthorizationDecision,
    AuthorizationError,
    enforce_authorization,
    revoke_authorization,
)
from research.authorization_v1.schema import AgentAuthorization, ActionClass

__all__ = [
    "AgentAuthorization",
    "ActionClass",
    "AuthorizationDecision",
    "AuthorizationError",
    "enforce_authorization",
    "revoke_authorization",
]
