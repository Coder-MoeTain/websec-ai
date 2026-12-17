# JSONL recovery report

Generated at 2026-12-10T10:08:18.537569+00:00.

Malformed records found: 0.
Recovered from original source JSONL: 0.
Quarantined unrecoverable records: 0.
Invented records: 0.
Source index size (raw sample ids and references): 12940.

Canonical integrity gate: PASS.

## Per-file summary

- `raw_dataset.jsonl`: status=ok, records=7639, malformed=0, sha256=dfd0f26c9086859442377d1457dd27dd14685201af7b75db816093b89d575e5e
- `normalized_dataset.jsonl`: status=ok, records=5740, malformed=0, sha256=de7737f062b638a99cf1e020025cf751131e8b9c314dd178fa399a9e0c835888
- `validated_dataset.jsonl`: status=ok, records=5740, malformed=0, sha256=66101d5efc503e260a0852268e12db86c77b40ed31136ff273858d8e0c3787b2
- `excluded.jsonl`: status=ok, records=1899, malformed=0, sha256=2176471bd67145bce3ca693175152c0225c38e140a5fc9f2b936608c99f70e1f
- `unverified.jsonl`: status=ok, records=2530, malformed=0, sha256=204f5f4a29b57eee390e2bca77ce4ef9097caf2ad287622da7960be4c2a834bc
- `malformed.jsonl`: status=ok, records=0, malformed=0, sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- `validation_failures.jsonl`: status=ok, records=0, malformed=0, sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- `splits/train.jsonl`: status=ok, records=1978, malformed=0, sha256=07a6230cb48fc65fd8fb695a691bae476b675ff4e9d748a2ef35c28be364e242
- `splits/validation.jsonl`: status=ok, records=443, malformed=0, sha256=d001041cf3e02894be208b04b93d51ce46973f36c6cce76edbb6d21e840be2aa
- `splits/test.jsonl`: status=ok, records=454, malformed=0, sha256=e5ce5be37cfff6e87f2e423e4e83b6f698f41a53ce5a791737872565b2c31c0f
- `splits/external_juliet.jsonl`: status=ok, records=259, malformed=0, sha256=93a3b885966b6bbca617818614d706929263399fe17b4075eb99c0bcb897d59f
- `splits/cross_project_test.jsonl`: status=ok, records=98, malformed=0, sha256=f40a65289dd81943d096ea980e4d11c0125c82ef8d49ebe6a0ecff57713cebff
- `v2/records.jsonl`: status=ok, records=2808, malformed=0, sha256=3e59093b33a9fc83bd8d952b4432f4570b6cd5531eea2117eaf4ebc46bd9782c
- `raw/badass/samples.jsonl`: status=ok, records=106, malformed=0, sha256=1261a5746967f21a8a721127bb53351fa55fcf7d702eaa2a65a0c81addb82f9a
- `raw/nist-sard-api/samples.jsonl`: status=ok, records=526, malformed=0, sha256=1058cc6a63bf844e6eb61900b7d4b0af70c581c60de6c751d58f1f4e582a6b3d
- `raw/nist-sard-juliet/samples.jsonl`: status=ok, records=259, malformed=0, sha256=2655a2989efbbc32aca268fc906a47977d37290613e2173599596371991067d6
- `raw/owasp-benchmark/samples.jsonl`: status=ok, records=2740, malformed=0, sha256=36b1a36a30ef6b63b99444ae71c70ce1d59e2eb72b261e4ed35aeb694f998816
- `raw/owasp-benchmark-python/samples.jsonl`: status=ok, records=1230, malformed=0, sha256=8d5d5e84b4b674b0f9fc2c0eb5e0d1dd8ddcda14e7ff798db3b5122234588d0f
- `raw/semgrep-rules/samples.jsonl`: status=ok, records=300, malformed=0, sha256=e8552cbaa3a4522e301910db56e7f0eeb19d163c6d0dc90facd584594a0768e3
- `raw/synthetic/samples.jsonl`: status=ok, records=248, malformed=0, sha256=1aacb5c705039762a801661a606a50707cedd77dffee3b13c697bcec10769d96
- `raw/zenodo-mlvd/samples.jsonl`: status=ok, records=2230, malformed=0, sha256=d4b81bacb88662d9c251545f0266854baed707c82a0f4af679b7e7c197d58457

## Actions

No repair or quarantine actions were required. The audited JSONL files parsed as objects.

## Notes

Source code fields contain escaped newlines. A byte count of the two-character sequence `\\n` is not a physical line break and is not a malformed record.
Original malformed payloads, when present, are copied under `data/quarantine/` and also listed in `reports/dataset/malformed_records.jsonl`.
Recovery only reloads a record that already exists in `data/raw/**/samples.jsonl`. Missing source code is never synthesized.
