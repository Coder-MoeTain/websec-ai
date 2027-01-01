"""Build and independently check the bilingual synthetic privacy corpus."""
import argparse
import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPLITS = {"train": 8000, "validation": 1000, "test": 1000}
LABELS = {
    "EMAIL": ("Email", "အီးမေးလ်"),
    "PHONE": ("Phone", "ဖုန်းနံပါတ်"),
    "ACCOUNT": ("Account ID", "အကောင့်အမှတ်"),
    "SESSION": ("Session ID", "အသုံးပြုချိန်အမှတ်"),
    "IP": ("Client IP", "စက်၏ IP"),
    "HANDLE": ("Username", "အသုံးပြုသူအမည်"),
}
SAFE = [
    ("Status", "အခြေအနေ"), ("Date", "ရက်စွဲ"), ("Latency", "ကြာချိန်"),
    ("Build", "ဗားရှင်း"), ("Items", "အရေအတွက်"), ("Error code", "အမှားကုဒ်"),
]
TASK = ("Replace email, phone, account ID, session ID, client IP and username "
        "values with [EMAIL], [PHONE], [ACCOUNT], [SESSION], [IP] and [HANDLE] "
        "respectively. Return only the text, preserving everything else.")
# Separate recognizer for checking generated examples, not a general PII detector.
RULES = {
    "EMAIL": r"[a-z]+[0-9]+@example\.(?:org|com|net)",
    "PHONE": r"\+1[ -]\d{3}[ -]555[ -]01\d{2}",
    "ACCOUNT": r"AC-\d{8}",
    "SESSION": r"demo_[a-f0-9]{16}",
    "IP": r"2001:db8:[a-f0-9]+::[a-f0-9]+",
    "HANDLE": r"@[a-z]+_\d{5}",
}
PATTERN = re.compile("|".join(f"(?P<{k}>{v})" for k, v in RULES.items()))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def values(rng, split):
    number = rng.randrange
    stem = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=6))
    sep = rng.choice([" ", "-"])
    # Fictional 555-0100 through 0199 only. Use different area codes per split.
    areas = (("202", "212", "312", "415", "617", "718", "206", "305"),
             ("213", "404"), ("303", "646"))[list(SPLITS).index(split)]
    return {
        "EMAIL": f"{stem}{number(1000)}@example.{rng.choice(['com','net','org'])}",
        "PHONE": sep.join(("+1", rng.choice(areas), "555", f"01{number(100):02}")),
        "ACCOUNT": f"AC-{number(10**8):08}",
        "SESSION": f"demo_{rng.getrandbits(64):016x}",
        "IP": f"2001:db8:{number(1,65536):x}::{number(1,65536):x}",
        "HANDLE": f"@{stem}_{number(100000):05}",
    }


def example(rng, split, family, template, lang, count):
    n = rng.randrange
    pool = values(rng, split)
    fields = []
    for kind in rng.sample(list(LABELS), count):
        label = LABELS[kind][rng.choice([0, lang])]
        fields.append((label, pool[kind], kind))
    if fields and n(8) == 0:
        fields.append(fields[0])
    safe_values = [str(rng.choice([200, 204, 304, 404, 503])),
                   f"2026-{n(1,13):02}-{n(1,29):02}", f"{n(5000)} ms",
                   f"v{n(10)}.{n(20)}.{n(30)}", str(n(1000)), f"ERR-{n(10**8):08}"]
    for idx in rng.sample(range(len(SAFE)), n(1, 4)):
        fields.append((SAFE[idx][lang], safe_values[idx], None))
    rng.shuffle(fields)
    joiner = rng.choice([" | ", ", ", "\n", " • ", " / "])
    source, target = [], []
    for label, value, kind in fields:
        key = label + rng.choice([": ", "=", " — ", " = "])
        quote = rng.choice(['"', '', '', "'"])
        source.append(key + quote + value + quote)
        target.append(key + quote + (f"[{kind}]" if kind else value) + quote)
    ref = f"R-{n(10**8):08}"
    raw, masked = [template.format(ref=ref, fields=joiner.join(x)) for x in (source, target)]
    spans = [{"start": m.start(), "end": m.end(), "label": m.lastgroup}
             for m in PATTERN.finditer(raw)]
    return {"id": digest(raw.encode()), "family": family, "language": ("en", "my")[lang],
            "synthetic": True, "spans": spans, "messages": [
                {"role": "system", "content": TASK}, {"role": "user", "content": raw},
                {"role": "assistant", "content": masked}]}


def rows():
    rng = random.Random(16017)
    groups = {k: [] for k in SPLITS}
    for i, line in enumerate((HERE / "patterns.tsv").read_text(encoding="utf8").splitlines()):
        split, en, my = line.replace("\\n", "\n").split("\t")
        for lang, template in enumerate((en, my)):
            for j in range(100):
                count = (0, 1, 2, 3, 4)[j % 5]
                groups[split].append(example(rng, split, i, template, lang, count))
    for group in groups.values():
        rng.shuffle(group)
    return groups


def audit(folder):
    ids, owners, stats = set(), {}, {}
    for split, total in SPLITS.items():
        path = folder / f"{split}.jsonl"
        languages, labels, families = Counter(), Counter(), set()
        unchanged = 0
        with path.open(encoding="utf8") as stream:
            for line in stream:
                row = json.loads(line)
                messages = row["messages"]
                task, raw, gold = [msg["content"] for msg in messages]
                if (task != TASK or row["synthetic"] is not True or
                        [m["role"] for m in messages] != ["system", "user", "assistant"]):
                    raise ValueError("invalid chat schema")
                if row["id"] != digest(raw.encode()) or row["id"] in ids:
                    raise ValueError("duplicate or incorrect id")
                ids.add(row["id"])
                family = row["family"]
                families.add(family)
                languages[row["language"]] += 1
                found = list(PATTERN.finditer(raw))
                spans = [{"start": m.start(), "end": m.end(), "label": m.lastgroup} for m in found]
                if spans != row["spans"] or PATTERN.sub(lambda m: f"[{m.lastgroup}]", raw) != gold:
                    raise ValueError("mask or span mismatch")
                unchanged += int(raw == gold)
                labels.update(m.lastgroup for m in found)
                keys = [("family", family)]
                for m in found:
                    value = re.sub(r"\D", "", m.group()) if m.lastgroup == "PHONE" else m.group()
                    keys.append((m.lastgroup, value))
                for key in keys:
                    if owners.setdefault(key, split) != split:
                        raise ValueError("cross-split family or value")
        if (languages != {"en": total // 2, "my": total // 2} or unchanged != total // 5
                or set(labels) != set(LABELS) or len(families) != total // 200):
            raise ValueError("unexpected distribution")
        stats[split] = dict(rows=total, languages=dict(languages), families=len(families),
                            unchanged=unchanged, spans=dict(labels), sha256=digest(path.read_bytes()))
    return {"version": "privacy-v1", "source": "original synthetic", "human_reviewed": 0,
            "splits": stats}


def build(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for split, data in rows().items():
        with (folder / f"{split}.jsonl").open("x", encoding="utf8", newline="\n") as out:
            for row in data:
                out.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    report = audit(folder)
    with (folder / "manifest.json").open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        report = audit(args.folder)
        if report != json.loads((args.folder / "manifest.json").read_text(encoding="utf8")):
            raise SystemExit("manifest mismatch")
    else:
        report = build(args.folder)
    print(json.dumps(report, indent=2))
