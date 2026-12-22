"""JEPA world-model sidecar v1 -- an advisory scorer, nothing more.

A clean-room, MIT-licensed reimplementation of ARTEX's optional JEPA-style
world-model concept. It consumes *secret-free* structural descriptions of HTTP
exchanges and returns numbers only: how surprising an answer was, how uncertain
the model is, and the probability a request changes nothing or is refused.

Design invariants (faithful to the concept, enforced here):

* **It decides nothing.** Outputs are advisory scores. It never names a host,
  never widens scope, never approves anything, and nothing it returns is stored
  as a fact.
* **No secrets reach the model.** Inputs are structural hashes, bucketed sizes,
  enums and numbers -- never URLs, headers, cookies, tokens or body text.
* **Untrained is neutral.** Without a trained checkpoint the scorer returns
  neutral zeros labelled ``untrained``; callers must act on nothing.
* **Fail-open.** Any error returns a neutral result; a broken scorer never
  blocks or pauses work.
* **Off by default.** ``WEBSEC_JEPA_MODE`` is ``off`` unless set to
  ``shadow`` or ``active``.
"""

from __future__ import annotations

from research.jepa_v1.features import ExchangeDescriptor, exchange_to_features, is_secret_free
from research.jepa_v1.model import MODEL_AVAILABLE, WorldModel, neutral_score
from research.jepa_v1.service import JepaService, jepa_mode

__all__ = [
    "ExchangeDescriptor",
    "exchange_to_features",
    "is_secret_free",
    "MODEL_AVAILABLE",
    "WorldModel",
    "neutral_score",
    "JepaService",
    "jepa_mode",
]
