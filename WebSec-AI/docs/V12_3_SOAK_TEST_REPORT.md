# V12.3 mixed-workload soak

**IMPLEMENTED BUT NOT VERIFIED** until a full 86,400-second run reaches a
terminal verdict and the job, report, and database checks pass. The live
[machine-readable summary](../reports/v12_3/soak_test_report.json) is updated
atomically by the runner. A missing end time is not a pass.

## What this run exercises

`scripts/soak_v123.py` uses a new Docker volume, a temporary authenticated
console and two read-only workers. All three are launched with `--network
none` and publish no ports. Requests go only to the WebSec-AI console inside
its container. The worker does not need the analyzer binaries or weights.

Every five minutes a wave submits four fixture HAR jobs through the console
and repeats each submission with its original idempotency key. Every twelfth
wave, the host prepares 1,000 source files/routes, 1,900 HAR transactions,
1,000 synthetic SARIF entries, 500 simulated saved passive alert records,
and eight real predictions using the pinned CPU checkpoint. These alert and
SARIF records are synthetic load fixtures, not scanner results. Preparation
uses the local model in an offline child with bounded threads; it does not
qualify Windows native inference for production. Source fixtures are removed
by their temporary-directory scope.

The initial and hourly drills create a controlled processing failure, cancel
an in-flight result inside a disposable callback, and abandon a real lease.
The normal worker recovers the abandoned report. Both worker containers are
restarted in rotation. Cancelled and failed jobs return no report; the
controlled failure has a fixed error record, and recovery must be attempt two.
JSON, HTML and Markdown are compared at each mixed wave. The final gate
rechecks the digest of every completed report, exactly one success audit
event per published job, SQLite integrity, foreign keys and WAL mode.

The JSONL stores timestamps, queue and processing timings, job counts,
database/WAL/SHM sizes, Docker CPU/memory samples, and cgroup peak memory
where exposed. It preserves any first failure and the model child's unfiltered
stderr separately. Performance data are for this host and fixture schedule.

## Earlier failure retained

`logs/v123-soak-smoke/events.jsonl` failed at **38.765 s**. JSON's middleware
had redacted path strings that HTML and Markdown included. The focused
regression reproduced the unredacted absolute path before the fix. The
text exports now use the same path projection as JSON; the database and
relative source evidence references are unchanged. The failing rehearsal
and its stderr were not overwritten.

The corrected Docker rehearsal (`logs/v123-soak-smoke-2/summary.json`)
reached a clean terminal result after **65.359 s**: 12 jobs, 10 succeeded
(one recovered), one intentionally failed, one cancelled, and nine
idempotent retries. There was one worker restart. Mean and maximum queue
times were **1.434 s** and **12.466 s**; mean and maximum processing times
were **0.213 s** and **2.404 s**. SQLite grew by 5,283,840 bytes and passed
integrity, foreign keys and WAL checks. This is a rehearsal, not a 24-hour
result. The fresh run uses the additional cgroup memory and SHM telemetry.

The fresh run began at **09:49:32 UTC on December 10, 2026**. The first
wave verified eight jobs: six successful, one deliberately failed, and
one cancelled. It recovered one lease and rejected five duplicate
publications on retry. The console's first measured cgroup memory peak
was **258.79 MiB** and the workers' peaks were **24.23 / 38.99 MiB**.
The 24-hour verdict cannot be available before December 11.

## Run from the repository root

```powershell
docker build --target console --tag websec-v123-console:local .
docker build --target passive-worker --tag websec-v123-worker:local .
python -m scripts.soak_v123 --output logs/v123-soak-24h `
  --summary reports/v12_3/soak_test_report.json `
  --console-image websec-v123-console:local --image websec-v123-worker:local
```

For a rehearsal, use fresh paths and add `--duration 65 --interval 25
--restart-every 20`. The runner refuses to overwrite an existing summary or
output directory. Short rehearsals cannot satisfy the release duration.
Keep the Docker engine and runner alive for the entire test window. On
termination or verification failure, preserve the original JSONL and
investigate before allocating a new output directory.
