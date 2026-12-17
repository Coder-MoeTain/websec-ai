# Beyond head truncation: context policies for CodeBERT source-code vulnerability detection

Research draft · WebSec-AI CodeBERT V2.2 · Dataset `1.0.0` ·
[Exact checkpoint identities](MODEL_INTEGRITY.md).
The independent study described below is prospective; no external results are claimed.

## Abstract

A source classifier limited to its first 256 or 512 tokens may omit
relevant code. On a shared 215-record development selection cohort, we
compared bounded head, overlapping sliding-window, function, and hybrid
policies using matched 256- and 512-position CodeBERT recipes and three
seeds. The 512-position Sliding Max policy covered 38 records truncated
by the 512-position head, but their default-threshold classifications
tied; mean average precision differed by only .0003. Separate development
calibration showed a substantial false-positive cost for increased recall.
These results support a context-coverage claim, not improved out-of-project
detection. A custodial, paired repository evaluation is specified.

## Motivation and related work

Long source inputs can place input validation, error-handling, and security
checks outside a head-only receptive field. Overlapping windows trade
more inference for coverage, but scores from the same file are correlated.
Max pooling may detect a strong local signal or amplify isolated false
alarms; smoothing may hide a rare signal. Function partitioning adds
syntactic structure but can break evidence that spans functions.

[CodeBERT (Feng et al., 2020)](https://arxiv.org/abs/2002.08155) provides
the pretrained language/code encoder. [Devign (Zhou et al., 2019)](https://arxiv.org/abs/1909.03496)
is an example of a graph-based vulnerability classifier that motivates
structured context; it is not an experimental baseline here. [An
investigation of deep learning for vulnerability detection (Chakraborty et
al.)](https://arxiv.org/abs/2009.07235) illustrates why results from one
dataset or split need not imply performance in deployment settings.

## Methods

The [development partition](DATASET_OVERLAP.md) contains 1,915 fit,
215 selection, and 280 calibration rows. It groups known projects and
detected clones. Synthetic records are retained and labeled as such in
development; independently reviewed labels are required for primary
external metrics. The binary endpoint is the recorded source-level
secure/vulnerable label, not a CWE or defect location.

Both training recipes used `microsoft/codebert-base`, inverse-frequency
weighted cross-entropy, three epochs, AdamW (`2e-5`, weight decay `.01`),
batch size 8, gradient accumulation 1, 6% linear warmup, and seeds 42,
43, and 44. Epoch choice used selection macro-F1. Scoring on that
selection cohort used head-only, overlapping mean/max/top-three, function
averaging (sliding fallback), or hybrid coverage weighting. For hybrid,
identical windows are deduplicated and overlapping scores share character
coverage. Policy ranking used three-seed MCC, then macro-F1, then average
precision. Seed 42 was registered to avoid choosing the best-looking seed.
No new training was conducted for this follow-up.

## Controlled development results

With the archived `score > .5` rule, 512 Sliding Max gave mean MCC
`.5828 ± .1715`, macro-F1 `.7688 ± .1068`, precision `.906 ± .004`,
and recall `.722 ± .198`. The 256 Head comparator gave MCC
`.4876 ± .0777` and macro-F1 `.7093 ± .0602`. This contrasts both
training lengths and scoring policies, so the difference does not
isolate a windowing effect. Fixed to the 512 recipe, Head tied Max on
classification and trailed on average precision `.9360` versus `.9363`.
At seed 42, Head and Max agreed on all 215 decisions despite differing
coverage. Function aggregation had mean MCC `.5826 ± .0412` and fell
back on 109 rows; hybrid shifted the specificity–recall balance. See
[paired errors](ABLATION.md) and the [full historical experiment report](../EXPERIMENTS.md).
The reported dispersions are sample standard deviations across seeds,
not independent project-level confidence intervals.

Registered development calibration on 280 already-accounted-for
development samples chose `0.3524026423692703` and gave precision
72.90%, recall 93.98%, specificity 49.12%, F1 82.11%, and MCC .4989.
The default `.5` cutoff gave precision 86.96%, recall 60.24%, and
specificity 86.84%. The raw Brier score was .1907 and ECE-10 was .1061.
These are in-cohort calibration diagnostics, not test results.

## Independent evaluation and statistical analysis

Status: blocked on a complete prior-use inventory and separate reviewed
calibration and test cohorts. The [prospective protocol](INDEPENDENT_EVALUATION.md)
freezes calibration before predictions and seals predictions before
gold-label release. Its primary contrast is paired Sliding Max minus
Head MCC at `score >= .5`; it resamples complete project families in
2,000 common bootstrap draws. Other contrasts are exploratory; language
results are withheld below preregistered support. No estimates, intervals,
or statistical superiority claims are reported for this phase.

## Limitations and threats to validity

Development selection serves both epoch and policy selection; resulting
metrics may be optimistic. Comparisons with earlier models on these
records are contaminated by documented prior use. Project and clone
keys depend on provenance and cannot rule out unknown forks or encoder
pretraining exposure. Language and source mix, synthetic examples,
recorded-label uncertainty, and real deployment prevalence can all
shift observed performance. Results from single-checkpoint slices do not
identify causal parser or long-range effects, and binary labels do not
validate evidence localization. Bootstrapping across project families
does not quantify seed variability or correct a non-representative
sample. The model remains research-only.
