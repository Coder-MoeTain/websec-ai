"""Lab assessment v1 -- end-to-end passive pipeline that *uses* the
ARTEX-integration clusters (C1/C2/C3/C10/C12/C13/C14) instead of only exposing
their status.

Clean-room, MIT-licensed. ARTEX is credited by concept (planner/worker
dispatch, evidence binding, exploration anchors); no ARTEX source is copied.

Passive and lab-only: it ingests HTTP exchanges that were ALREADY observed
against the designated lab (127.0.0.1:3000) and runs the analysis clusters over
them. It makes no requests of its own, and every finding is advisory
(``needs_human_confirmation``) -- nothing is auto-confirmed.
"""

from __future__ import annotations

from research.lab_assessment_v1.pipeline import (
    AssessmentResult,
    LabAssessment,
    run_assessment,
)

__all__ = ["AssessmentResult", "LabAssessment", "run_assessment"]
