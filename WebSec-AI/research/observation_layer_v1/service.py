"""High-level retrieval / inspection API for Observation Layer (Task 7.2)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from research.observation_layer_v1.adapters import LIVE_CAPTURE_TOOLS, capture_payload, run_and_capture
from research.observation_layer_v1.artifact_store import ArtifactStore
from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.observation_store import ObservationStore
from research.observation_layer_v1.paths import default_root, ensure_layout
from research.observation_layer_v1.schemas import DualWriteRequest, DualWriteReceipt, ObservationRecord


class ObservationLayerService:
    def __init__(self, root: Path | None = None):
        self.root = ensure_layout(root)
        self.coordinator = DualWriteCoordinator(self.root)
        self.artifacts = ArtifactStore(self.root)
        self.observations = ObservationStore(self.root)

    def store(self, request: DualWriteRequest) -> DualWriteReceipt:
        return self.coordinator.dual_write(request)

    def get_observation(self, observation_id: str) -> ObservationRecord:
        return self.observations.get(observation_id)

    def get_artifact_bytes(self, artifact_ref: str, *, verify: bool = True) -> bytes:
        return self.artifacts.get_bytes(artifact_ref, verify=verify)

    def get_artifact_for_observation(self, observation_id: str, *, verify: bool = True) -> tuple[ObservationRecord, bytes]:
        obs = self.observations.get(observation_id)
        data = self.artifacts.get_bytes(obs.raw_artifact_ref, verify=verify)
        return obs, data

    def verify_artifact(self, artifact_ref: str) -> dict[str, Any]:
        return self.artifacts.verify(artifact_ref)

    def search_observations(self, **kwargs: Any) -> list[ObservationRecord]:
        return self.observations.search(**kwargs)

    def list_artifact_metadata(self, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.artifacts.list_metadata(limit=limit)

    def list_incomplete(self) -> list[dict[str, Any]]:
        return self.coordinator.list_incomplete()

    def reconcile_orphans(self) -> dict[str, Any]:
        return self.coordinator.reconcile_orphans()

    def recover_partial(self, idempotency_key: str) -> DualWriteReceipt:
        return self.coordinator.recover_partial(idempotency_key)

    def run_and_capture(self, tool_id: str, arguments: dict[str, Any] | None, *, assessment_id: str):
        return run_and_capture(tool_id, arguments, assessment_id=assessment_id, coordinator=self.coordinator)

    def status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "research_only": True,
            "root": str(self.root),
            "default_root_env": "WEBSEC_OBS_ROOT",
            "schema_version": "websec_observation_v1.0.0",
            "live_capture_tools": sorted(LIVE_CAPTURE_TOOLS),
            "scanners_enabled": False,
            "default_agent_wired": False,
            "model_chat_wired": False,
        }


def get_service(root: Path | None = None) -> ObservationLayerService:
    return ObservationLayerService(root or default_root())
