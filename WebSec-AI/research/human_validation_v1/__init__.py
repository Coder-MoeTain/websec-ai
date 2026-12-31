"""Phase 16 Human Validation Center.

Blinded, auditable human review for Phase 5, VulnShop ground truth, and the
independent evaluation draft. This package does not train models, load GPU
weights, or open sealed gold answers.
"""

PROTOCOL_VERSION = "human_validation_v1.0.0"
DECISIONS = ("SUPPORTED", "NOT_SUPPORTED", "UNDETERMINED")
CONFIDENCE = ("HIGH", "MEDIUM", "LOW")
