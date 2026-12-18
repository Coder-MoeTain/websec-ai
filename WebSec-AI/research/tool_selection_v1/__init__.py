"""Task 8.2 — offline model-driven typed tool selection (research-only).

Validates ToolProposal objects against tool_registry_v1 metadata.
Does NOT execute tools, change production Agent/Model Chat, or grant authorization.
"""

from __future__ import annotations

__schema_version__ = "websec_tool_proposal_v1.0.0"

from research.tool_selection_v1.schema import ToolProposal, SelectionDecision
from research.tool_selection_v1.validate import validate_selection_decision

__all__ = [
    "ToolProposal",
    "SelectionDecision",
    "validate_selection_decision",
    "__schema_version__",
]
