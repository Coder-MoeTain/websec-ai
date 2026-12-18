"""Phase 8 Command Center — read-only research API for the 3D UI.

Does not start scanners, modify FROZEN models, or grant authorization.
"""

__all__ = ["router"]

from research.phase8_command_center_v1.api import router
