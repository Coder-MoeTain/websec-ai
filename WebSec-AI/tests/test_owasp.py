from pathlib import Path

from src.dataset.sources.owasp_benchmark import collect_benchmark, parse_expected_results


def test_expected_results_parser(tmp_path: Path):
    csv_path = tmp_path / "expectedresults-1.2.csv"
    csv_path.write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001,pathtraver,true,22\n"
        "BenchmarkTest00008,sqli,false,89\n"
        "BenchmarkTest00003,hash,true,328\n",
        encoding="utf-8",
    )
    rows = parse_expected_results(csv_path)
    assert rows[0]["cwe_number"] == "22"
    assert rows[1]["real_vulnerability"] == "false"
    assert len(rows) == 3


def test_benchmark_collector_keeps_supported_labels_and_preserves_other_cwes(tmp_path: Path):
    (tmp_path / "expectedresults-1.2.csv").write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001,pathtraver,true,22\n"
        "BenchmarkTest00003,hash,true,328\n",
        encoding="utf-8",
    )
    test_dir = tmp_path / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"
    test_dir.mkdir(parents=True)
    (test_dir / "BenchmarkTest00001.java").write_text("class BenchmarkTest00001 {\n  void go() {}\n}\n", encoding="utf-8")
    (test_dir / "BenchmarkTest00003.java").write_text("class BenchmarkTest00003 {\n  void go() {}\n}\n", encoding="utf-8")
    records, summary = collect_benchmark(tmp_path, "abc123")
    supported = [record for record in records if record["cwe_id"] == "CWE-22"]
    preserved = [record for record in records if record["cwe_id"] == "CWE-328"]
    assert summary["supported_records"] == 1
    assert supported[0]["label"] == 1
    assert supported[0]["supervision_eligible"] is True
    assert supported[0]["provenance"]["license"] == "GPL-2.0-only"
    assert preserved[0]["supervision_eligible"] is False
    assert preserved[0]["validation"]["status"] == "unsupported_cwe"
