"""Research-only Unified Observation Layer (Task 7.2).

Not wired into default Model Chat or default Agent run_agent path.
Enable dual-write capture via adapters / research APIs only.
"""

from __future__ import annotations

__schema_version__ = "websec_observation_v1.0.0"
__artifact_manifest_version__ = "artifact_manifest_v1.0.0"

from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.paths import default_root

__all__ = [
    "DualWriteCoordinator",
    "default_root",
    "__schema_version__",
    "__artifact_manifest_version__",
]
