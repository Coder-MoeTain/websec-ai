# Research methodology

## Objectives

The project studies whether a shared code encoder can detect vulnerable web-application code, assign the ten target CWE categories, and do so with evidence that is separated by project and language. Those are three claims. A working module is not one of the claims.

## Dataset construction

v1 files in `data/v1/` stay as they were extracted from the pre-upgrade archive. The working validated file is migrated by `python -m src.dataset.migrate` into `data/v2/records.jsonl`. Migration copies labels. It does not create rows and does not assign a CWE that the source record did not have.

A record with no usable CWE keeps `vulnerability_type: unknown` and an empty `cwe_labels` list. A record may carry more than one CWE. None of the migrated rows does.

Authentication (CWE-287) and authorization (CWE-862) records are marked `partially_verified`. The taxonomy says a single function is weak evidence for those categories.

## Labels

Supervised training accepts `vulnerability_label` 0 or 1, a non-empty CWE list, verification `verified` or `partially_verified`, and `supervision_eligible`. Unverified Semgrep annotations, conflicts, and unknown labels stay out. Unknown CWE positions are masked in the multi-task loss. They are not negative labels.

Synthetic rows remain marked `synthetic`. They can be used in training when the split places them there, and a slice that is only synthetic is not scored as an independent result.

## Splits

Track A is the existing in-domain split. Groups that share a family, pair, project, or duplicate cluster stay together. Track B holds out whole SARD projects. Track C reports each language of the in-domain test separately. Track D leaves Juliet external. Track E defines text transforms and does not score them without a frozen model.

Test rows are not used to fit the TF-IDF vectorizer, to choose a checkpoint, or to fit a temperature.

## Models and baselines

The encoder is `microsoft/codebert-base`. The v2 model adds binary, multi-label CWE, localization, and confidence heads. Training code exists. The reported evaluation is the majority baseline and two TF-IDF linear models, because those could be fit without a multi-hour encoder run. Semgrep and CodeQL were not executed. A missing binary is not a missed detection.

## What this revision does not claim

It does not claim a 12,000-record dataset, multi-language generalization, a trained detector, or a comparison against a static-analysis product.
