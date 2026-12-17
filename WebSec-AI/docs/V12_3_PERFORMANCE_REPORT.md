# V12.3 performance verification — December 10, 2026

These are bounded offline fixture measurements, not a production capacity
claim. No target traffic was sent and fixture source code was not executed.

On Windows 11 build 26300, Python 3.12.10 and SQLite 3.49.1,
`python -m scripts.benchmark_v121` exited 0 (12.308 s outer wall time).
It exercises the current source, not a copy of the previous release.

| Offline workload | Input | Measured time | Peak traced Python allocations |
|---|---:|---:|---:|
| HAR normalization | 1,900 records; 3,582,330 bytes | 0.359 s | 8.49 MiB |
| Saved ZAP messages | 1,900 records; 3,599,404 bytes | 0.341 s | 7.29 MiB |
| Route inventory | 1,000 files; 1,000 routes | 1.543 s | 8.12 MiB |
| Concurrent queue drain | 40 jobs; two threads | 1.031 s | 0.67 MiB |

No import warnings or failed jobs were observed. The two workers processed
21 and 19 jobs; SQLite grew from 36,864 to 2,400,256 bytes with 100 captured
records per job. `tracemalloc` does not measure native memory, total RSS or
CPU utilization. See [static analysis verification](V12_3_STATIC_ANALYSIS_VERIFICATION.md)
for the measured two-file and 1,000-file Semgrep workloads and real CodeQL
timings. See [model integrity](V12_3_MODEL_INTEGRITY_REPORT.md) for the bounded
CPU/CUDA batch checks, not throughput or accuracy claims.

The [mixed soak](V12_3_SOAK_TEST_REPORT.md) separately records synthetic large
SARIF and passive alert imports, real eight-item CPU model batches, queue
latency, report serialization, Docker CPU/memory, and growth of the test DB.
Its fault-injection failures are counted separately from unexpected failures.

The first live mixed wave completed in **44.937 s**, including a planned
lease expiry and restart. Parsing 249,975 bytes of synthetic SARIF
(1,000 observations) took **1.448 s**, with **64.01 MiB** peak traced
allocations. Importing 107,902 bytes of synthetic passive alerts
(500 observations) took **0.068 s** and **0.71 MiB**. That worker job also
produced all three report formats from the same stored evidence. Host model
preparation measured **9.893 s** to load the pinned model and **2.527 s**
for the eight-item classification call. These measurements include work on
the shared development host; the model figures are not server latencies.

## Deployment implications

Keep the existing 1,000,000-byte browser upload limit, 8 MiB CLI input limit,
4 MiB normalized queue payload limit and 8 MiB stored result limit. Retain the
local WAL volume, a single authenticated console and a small bounded worker
pool pending actual deployment capacity measurements. Measure storage and
latency against the site's approved evidence mix and retention period before
setting a job-throughput or recovery objective. Neither this run nor a short
soak establishes saturation, peak host requirements, or a production SLA.
