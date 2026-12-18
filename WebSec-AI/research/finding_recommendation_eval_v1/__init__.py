"""Phase 8.9C — offline evaluation of finding-driven recommendations."""

from research.finding_recommendation_eval_v1.dataset import DATASET_ID, build_cases
from research.finding_recommendation_eval_v1.evaluate import run_evaluation

__all__ = ["DATASET_ID", "build_cases", "run_evaluation"]
