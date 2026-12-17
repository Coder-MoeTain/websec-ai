"""Replay the real optional API in-process without starting a network listener."""

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_eval import STUDY
from src.web.app import create_app
from src.web import codebert_v22_api


if __name__ == "__main__":
    route = "/api/research/codebert-v22/predict"
    with patch.dict(os.environ, {"WEBSEC_CODEBERT_V22_RESEARCH": "0"}):
        assert route not in create_app().openapi()["paths"]
    # This directory layout is only for the disposable runner's /study mount.
    # The installed application resolves reports/codebert_v22 directly.
    with patch.dict(os.environ, {"WEBSEC_CODEBERT_V22_RESEARCH": "1", "WEBSEC_API_TOKENS": "",
                                "WEBSEC_API_TOKEN": "codebert-v22-local-fixture", "WEBSEC_API_ROLE": "researcher"}):
        with patch.object(codebert_v22_api, "RESEARCH_ROOT", STUDY):
            client = TestClient(create_app())
            token = {"Authorization": "Bearer codebert-v22-local-fixture"}
            assert client.get("/research/codebert-v22").status_code == 401
            assert client.get("/research/codebert-v22", headers=token).status_code == 200
            replies = {}
            for device in ("cpu", "cuda"):
                response = client.post(route, headers=token, json={
                    "source_code": "def greet(name):\n    return 'Hello, ' + name\n",
                    "language": "python", "source_file": "fixture.py", "device": device,
                })
                response.raise_for_status()
                replies[device] = response.json()
    cpu, cuda = replies["cpu"], replies["cuda"]
    for r in replies.values():
        assert r["advisory_only"] is True and r["confirmed_vulnerability"] is False and r["window_scores"]
    assert cpu["checkpoint_sha256"] == cuda["checkpoint_sha256"] and cpu["predicted_label"] == cuda["predicted_label"]
    assert abs(cpu["probability"] - cuda["probability"]) <= 1e-4
    publish(STUDY / "interface_smoke.json", {"status": "VERIFIED", "research_route": route, "scores": replies})
