import json
import pytest

from scripts.privacy_v1.build import audit, build, digest


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    folder = tmp_path_factory.mktemp("privacy")
    return folder, build(folder)


def test_reproducible(corpus, tmp_path):
    folder, manifest = corpus
    assert audit(folder) == build(tmp_path) == manifest
    assert sum(x["rows"] for x in manifest["splits"].values()) == 10000
    assert sum(x["unchanged"] for x in manifest["splits"].values()) == 2000


@pytest.mark.parametrize("mode", ["label", "unchanged", "duplicate", "family", "value"])
def test_reject_corruption(corpus, tmp_path, mode):
    folder, _ = corpus
    for name in ("test", "validation", "train"):
        (tmp_path / f"{name}.jsonl").write_bytes((folder / f"{name}.jsonl").read_bytes())
    path = tmp_path / "validation.jsonl"
    data = [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]
    row = next(r for r in data if r["spans"])
    reason = "mask or span"
    if mode == "label":
        row["spans"][0]["end"] += 1
    elif mode == "unchanged":
        next(r for r in data if not r["spans"])["messages"][2]["content"] += "!"
    elif mode == "duplicate":
        data.append(row)
        reason = "duplicate"
    elif mode == "family":
        row["family"] = 0
        reason = "cross-split"
    else:
        with (folder / "train.jsonl").open(encoding="utf8") as src:
            extra = json.loads(next(line for line in src if json.loads(line)["spans"]))
        extra["family"] = row["family"]
        for msg in extra["messages"][1:]:
            msg["content"] += "!"
        extra["id"] = digest(extra["messages"][1]["content"].encode())
        data.insert(0, extra)
        reason = "cross-split"
    path.write_text("".join(json.dumps(r) + "\n" for r in data), encoding="utf8")
    with pytest.raises(ValueError, match=reason):
        audit(tmp_path)
