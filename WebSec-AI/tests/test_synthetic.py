from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.generate_synthetic import build_records


def test_synthetic_catalog_covers_every_language_and_cwe():
    records = build_records()
    assert records
    assert all(record["synthetic"] is True for record in records)
    assert all(record["provenance"]["source"] == "synthetic" for record in records)
    assert all(record["provenance"]["real_world"] is False for record in records)
    assert all("not a real-world vulnerability" in record["explanation"] for record in records)
    seen = {(record["language"], record["cwe_id"], record["label"]) for record in records}
    for language in LANGUAGES:
        for cwe_id in CWE_NAMES:
            assert (language, cwe_id, 0) in seen
            assert (language, cwe_id, 1) in seen
    pair_ids = {record["provenance"]["pair_id"] for record in records}
    for pair_id in pair_ids:
        labels = {record["label"] for record in records if record["provenance"]["pair_id"] == pair_id}
        assert labels == {0, 1}
        projects = {record["provenance"]["project_id"] for record in records if record["provenance"]["pair_id"] == pair_id}
        assert projects == {pair_id}


def test_secure_and_vulnerable_code_differ():
    records = build_records()
    by_pair = {}
    for record in records:
        by_pair.setdefault(record["provenance"]["pair_id"], {})[record["label"]] = record["source_code"]
    for codes in by_pair.values():
        assert codes[0] != codes[1]
        assert codes[0].strip()
        assert codes[1].strip()
