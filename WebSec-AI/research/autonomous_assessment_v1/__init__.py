"""Phase 8.12 — end-to-end autonomous security assessment (LIVE-capable, DRY_RUN default).

Extends Phase 8.11 autonomous_execution_v1 without replacing it.
LIVE subprocess launch remains deferred until separate explicit approval.
"""

from research.autonomous_assessment_v1.assessment import ASSESSMENT_STORE
from research.autonomous_assessment_v1.states import VerificationState

__all__ = ["ASSESSMENT_STORE", "VerificationState"]
