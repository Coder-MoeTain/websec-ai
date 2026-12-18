# Experiment protocol

## Selection

Validation macro F1 is the selection metric for a future neural run. The test split is not read for that choice. Thresholds, if a later run needs them, are chosen on validation and then frozen.

`python -m src.training.train_multitask` records the configured seeds 41, 42, and 43 and does not launch them. Reporting one best seed is not the protocol.

## This revision's executed comparison

`python -m src.evaluation.run_all` fits on `data/v2/splits/train.jsonl` and scores `data/v2/splits/test.jsonl`.

- Majority label, tie broken toward vulnerable.
- TF-IDF bigrams with logistic regression, class-balanced, seeds 41, 42, and 43.
- The same logistic regression without class weights, seed 41.
- TF-IDF with a class-balanced linear SVM, seed 41.

The logistic-regression macro F1 interval is a percentile bootstrap of 1,000 resamples, seed 42. The paired test is McNemar with a continuity correction. The effect size is Cohen's h on accuracy. Undefined metrics stay null.

## Ablations

`configs` and `src/evaluation/ablation.py` record eight research questions, A through H. Their neural status is `not_run`. The class-weight comparison that did run is marked `tfidf_logistic_regression_only` and does not answer the retired binary classifier question.

## Tracks that are not scored yet

Cross-project, cross-language, Juliet, and robustness outputs are written so a later model can be scored separately. Those scores are not averaged with the in-domain number.

## Hardware

The protocol allows CUDA, Apple MPS, and CPU. This checkout ran the linear baselines on CPU. MPS defaults are batch size 2 and maximum length 256. They were not exercised.
