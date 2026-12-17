"""One-off smoke for Task 7.2 reports (research-only)."""

from __future__ import annotations

import shutil
from pathlib import Path

from research.observation_layer_v1.schemas import DualWriteRequest, Provenance
from research.observation_layer_v1.service import ObservationLayerService

root = Path("datasets/artifacts/observation_layer_v1/_smoke_7_2")
if root.exists():
    shutil.rmtree(root)
svc = ObservationLayerService(root)
raw = b'{"smoke":true,"task":"7.2"}'
r = svc.store(
    DualWriteRequest(
        assessment_id="asmt_smoke",
        tool_id="platform_status",
        observation_type="platform_snapshot",
        normalized_data={"smoke": True},
        raw_bytes=raw,
        media_type="application/json",
        provenance=Provenance(producer="smoke"),
        idempotency_key="smoke_7_2",
    )
)
v = svc.verify_artifact(r.artifact_ref)
_obs, data = svc.get_artifact_for_observation(r.observation_id)
print("STATUS", r.status.value)
print("OBS", r.observation_id)
print("REF", r.artifact_ref)
print("SHA", r.artifact_sha256)
print("VERIFY", v["ok"], v["actual_sha256"])
print("MATCH", data == raw)
print("ROOT", root.resolve())
