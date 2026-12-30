#!/usr/bin/env python3
"""Build a training set from data the project already holds: OWASP Benchmark code and NVD records.

The first training set (datasets/training/train.jsonl) asked about Benchmark tests by number without
showing the code, and about CVEs "using the supplied NVD description" without supplying it. Here the
code or the record is always in the question, or the answer says that it is missing.

No code is written by this script or by a model. Labels come from expectedresults-1.2.csv and NVD.
The old split is kept: old test items are never used, and items named in any evaluation set are left out.
Old files are only read.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[3]
BENCH = ROOT / "datasets" / "raw" / "owasp_benchmark"
NVD = ROOT / "datasets" / "normalized" / "nvd_cve" / "nvd_cve.jsonl"
OLD = {"train": ROOT / "datasets/training/train.jsonl", "validation": ROOT / "datasets/validation/validation.jsonl",
       "test": ROOT / "datasets/testing/test.jsonl"}
OUT = ROOT / "datasets" / "training" / "websec_source_grounded_v4"
VERSION = "websec_source_grounded_v4.0.0"

CODE_SYSTEM = "You are a careful secure-code reviewer. Answer with one JSON object and nothing else."
CVE_SYSTEM = (
    "You are an evidence-grounded cybersecurity assessment assistant. Use only the record supplied in the question. "
    "Say so when something is not in it. Do not invent CVE, CWE, or ATT&CK relationships."
)
NO_RECORD_PERCENT = 8  # share of CVE questions that supply no record, so the right answer is to say so

# ---------------------------------------------------------------- Java layout

def strip_java_comments(text: str) -> str:
    return re.sub(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/',
        lambda m: " " if m.group(0).startswith(("//", "/*")) else m.group(0), text, flags=re.S)


def _tidy(statement: str) -> str:
    """Put one statement on one line without touching its strings."""
    parts = re.split(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')', statement)
    for i in range(0, len(parts), 2):
        s = re.sub(r"\s+", " ", parts[i])
        parts[i] = re.sub(r"\(\s+", "(", re.sub(r"\s+([.)])", r"\1", s))
    return "".join(parts).strip()


def statements(text: str) -> Iterator[tuple[int, str]]:
    """Yield (depth, statement). Braces inside parentheses or array values stay in their statement."""
    depth = parens = inline = 0
    start = i = 0
    while i < len(text):
        ch = text[i]
        if ch in "\"'":
            i += re.match(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', text[i:], re.S).end()
            continue
        if ch == "(":
            parens += 1
        elif ch == ")":
            parens -= 1
        elif parens == 0:
            before = text[start:i].rstrip()
            if ch == "{" and (inline or before.endswith(("=", "]", ","))):
                inline += 1
            elif ch == "}" and inline:
                inline -= 1
            elif not inline and ch in ";{}":
                piece = _tidy(text[start : i + 1])
                if ch == "}":
                    depth -= 1
                if piece:
                    yield depth, piece
                if ch == "{":
                    depth += 1
                start = i + 1
        i += 1


def layout(rows: list[tuple[int, str]]) -> str:
    out: list[str] = []
    for depth, piece in rows:
        if out and out[-1].strip() == "}" and re.match(r"(else|catch|finally)\b", piece):
            out[-1] += " " + piece
        else:
            out.append("  " * depth + piece)
    return "\n".join(out)


def drop_block(rows: list[tuple[int, str]], opening: str) -> list[tuple[int, str]]:
    """Remove the method whose first statement contains the given text."""
    for i, (depth, piece) in enumerate(rows):
        if opening in piece and piece.endswith("{"):
            end = next(j for j in range(i + 1, len(rows)) if rows[j] == (depth, "}"))
            return rows[:i] + rows[end + 1 :]
    return rows


# Wording that tells a reader the answer. The replacements are shared, so they do not give it away either.
NEUTRAL = [
    ('"This_should_always_happen"', '"text"'), ('"This should never happen"', '"text"'), ('"safe!"', '"text"'),
    ('"alsosafe"', '"text"'), ('"barbarians_at_the_gate"', '"text"'),
    # Spellings that Benchmark uses almost only in files with one of the two answers.
    ('"bobs_your_uncle"', '"other"'), ("\"bob's your uncle\"", '"other"'), ('"bob"', '"other"'),
    ('"a_Value"', '"a-Value"'), ('"another_Value"', '"another-Value"'),
    ("getTheParameter", "read"), ("getTheValue", "read"),  # the helper is shown, so its body tells them apart
    ('"moresafe"', '"last"'), ('"safe"', '"first"'),
    ("benchmark.properties", "app.properties"), ("benchmarkprops", "appProperties"),
    ('" SafeStuff"', '" OtherText"'), ("getInsecureOSCommandString", "getOSCommandPrefix"), ("Weak Randomness Test", "Randomness Test"),
    ("org.owasp.benchmark.helpers.", "app.helpers."),
]
GIVEAWAY = re.compile(r"benchmark|\bsafe|safe\b|never|always|insecure|vuln|attack|inject|weak|/(?:sqli|xss|cmdi|hash|crypto|weakrand|"
                      r"trustbound|pathtraver|ldapi|xpathi|securecookie)-\d", re.I)


def clean_java(text: str, test_id: str) -> str:
    text = strip_java_comments(text)
    text = text[text.index("@WebServlet") :]
    text = re.sub(r"^@WebServlet\(.*?\)\s*(?=public class)", "", text, flags=re.S)
    text = re.sub(rf"/[a-z]+-\d\d/{test_id}(\.html)?", "/page", text)
    text = text.replace(f"class {test_id}", "class PageHandler").replace(test_id, "value").replace('"BenchmarkTest"', '"value"')
    for old, new in NEUTRAL:
        text = text.replace(old, new)
    text = re.sub(r'"Safe(?=[A-Z][a-z]+")', '"', text)  # user names such as "SafeIngrid" mark the clean files
    rows = [r for r in statements(text) if "serialVersionUID" not in r[1]]
    return layout(drop_block(rows, "void doGet("))


# ---------------------------------------------------------------- Benchmark questions

WEAK = {  # Benchmark category: (class, CWE, meaning, pattern of the line in question)
    "sqli": ("SQL_INJECTION", "CWE-89", "user input becomes part of the text of an SQL statement", r"\bsql = |String sql\b"),
    "cmdi": ("COMMAND_INJECTION", "CWE-78", "user input changes a command run by the operating system", r"\.exec\(|new ProcessBuilder\(|\.command\(|pb\.start\("),
    "ldapi": ("LDAP_INJECTION", "CWE-90", "user input becomes part of an LDAP filter", r"String filter = |\.search\("),
    "xpathi": ("XPATH_INJECTION", "CWE-643", "user input becomes part of an XPath expression", r"String expression = |\.evaluate\(|\.compile\("),
    "pathtraver": ("PATH_TRAVERSAL", "CWE-22", "user input decides which file is opened", r"new (java\.io\.)?File(InputStream|OutputStream)?\(|Paths\.get\(|\.resolve\(|fileName = |new java\.net\.URI\("),
    "xss": ("XSS", "CWE-79", "user input is written to the page without escaping", r"(getWriter\(\)|\bout)\.(print|println|write|format|printf|append)\("),
    "trustbound": ("TRUST_BOUNDARY", "CWE-501", "user input is stored in the session as if it were trusted", r"getSession\(\)\.(putValue|setAttribute)\("),
    "hash": ("WEAK_CRYPTO", "CWE-328", "a broken hash algorithm is used", r"MessageDigest\.getInstance\("),
    "crypto": ("WEAK_CRYPTO", "CWE-327", "a broken or weak cipher is used", r"Cipher\.getInstance\(|getCipher\("),
    "weakrand": ("WEAK_RANDOM", "CWE-330", "a predictable random number generator is used for a secret value", r"new java\.util\.Random\(|Math\.random\(|SecureRandom"),
    "securecookie": ("INSECURE_CONFIG", "CWE-614", "a cookie is sent without the Secure flag", r"\.setSecure\("),
}
WHY = {
    "sqli": ("User input becomes part of the SQL text.", "User input does not become part of the SQL text.", "Use a ? placeholder and bind the value."),
    "cmdi": ("User input reaches the command that is run.", "User input does not reach the command that is run.", "Do not pass user input to a command; choose from fixed values."),
    "ldapi": ("User input becomes part of the LDAP filter.", "User input does not become part of the LDAP filter.", "Escape the value for LDAP filters."),
    "xpathi": ("User input becomes part of the XPath expression.", "User input does not become part of the XPath expression.", "Use XPath variables instead of joining text."),
    "pathtraver": ("User input decides which file is opened.", "User input does not decide which file is opened.", "Choose the file from a fixed list, or check that the final path stays in the allowed folder."),
    "xss": ("User input is written to the page without escaping.", "User input does not reach the page unescaped.", "Escape the value for HTML before writing it."),
    "trustbound": ("User input is stored in the session as trusted data.", "The session value does not come from user input.", "Validate the value before storing it in the session."),
    "hash": ("{alg} is a broken hash algorithm.", "{alg} is not a broken hash algorithm.", "Use SHA-256 or stronger, and a slow password hash for passwords."),
    "crypto": ("{alg} is a weak cipher choice.", "{alg} is not a weak cipher choice.", "Use AES in GCM mode."),
    "weakrand": ("This generator is predictable, so the value can be guessed.", "SecureRandom is made for secret values.", "Use java.security.SecureRandom."),
    "securecookie": ("The cookie can be sent over an unencrypted connection.", "The cookie is only sent over encrypted connections.", "Call setSecure(true)."),
}


def _helper(name: str, method: str, shown_as: str | None = None) -> str:
    """One helper method, copied from the Benchmark source and laid out like the rest."""
    text = strip_java_comments((BENCH / f"src/main/java/org/owasp/benchmark/helpers/{name}.java").read_text(encoding="utf-8"))
    rows = list(statements(text))
    i = next(i for i, (_, s) in enumerate(rows) if re.search(rf"\b{method}\(", s) and s.endswith("{") and "public" in s)
    end = next(j for j in range(i + 1, len(rows)) if rows[j] == (rows[i][0], "}"))
    out = layout([(d - rows[i][0], s) for d, s in rows[i : end + 1]]).replace(method, shown_as or method)
    return out.replace("org.owasp.benchmark.helpers.", "app.helpers.")


def settings() -> dict[str, str]:
    lines = (BENCH / "src/main/resources/benchmark.properties").read_text(encoding="utf-8").splitlines()
    return dict(l.strip().split("=", 1) for l in lines if re.match(r"\w+Alg\d=", l))


def algorithm(line: str, code: str, props: dict[str, str]) -> str | None:
    """The algorithm name at this line, following the settings file when the code reads it from there."""
    literal = re.search(r'getInstance\("([^"]+)"', line)
    if literal:
        return literal.group(1)
    prop = re.search(r'getProperty\("(\w+)"', code)
    return props.get(prop.group(1)) if prop else None


def benchmark_row(test_id: str, category: str, vulnerable: bool, split: str) -> dict[str, Any]:
    source = (BENCH / f"src/main/java/org/owasp/benchmark/testcode/{test_id}.java").read_text(encoding="utf-8")
    code = clean_java(source, test_id)
    leak = GIVEAWAY.search(code)
    if leak:
        raise ValueError(f"give-away text {leak.group(0)!r}")
    cls, cwe, meaning, pattern = WEAK[category]
    lines = [l.strip() for l in code.splitlines() if re.search(pattern, l)]
    if category == "xss":
        lines = [l for l in lines if re.search(r"\b(bar|param|obj|sb\w*)\b", re.sub(r'"(?:\\.|[^"\\])*"', "", l))]
    if category == "pathtraver":
        lines = [l for l in lines if re.search(r"\b(bar|param|startURIslashes)\b", l)] or [l for l in lines if "(fileName" in l]
    if not lines:
        raise ValueError("line in question not found")
    line = lines[-1] if category in {"xss", "securecookie"} else lines[0]

    props, extra, alg = settings(), [], None
    used = sorted(set(re.findall(r'getProperty\("(\w+)"', code)))
    if used:
        extra.append("Settings file:\n" + "\n".join(f"{k}={props[k]}" for k in used))
    called = sorted(set(re.findall(r"\bscr\.(\w+)\(", source)))
    if len(called) > 1:
        raise ValueError("two request helpers")
    helpers = [_helper("SeparateClassRequest", m, "read") for m in called]
    if "ThingFactory.createThing" in code:
        helpers.append(_helper("Thing2", "doSomething"))
    if "Utils.getCipher(" in code:
        helpers.append(_helper("Utils", "getCipher"))
    if helpers:
        extra.append("Helper methods called above:\n```java\n" + "\n\n".join(helpers) + "\n```")
    if category in {"hash", "crypto"}:
        alg = algorithm(line, code + "\n".join(helpers), props) or algorithm("\n".join(helpers), "", props)
        if not alg:
            raise ValueError("algorithm not visible")
    yes, no, fix = (t.format(alg=alg) for t in WHY[category])
    why = yes if vulnerable else no
    shown = "\n\n".join([f"```java\n{code}\n```", *extra])

    if int(hashlib.sha256(test_id.encode()).hexdigest(), 16) % 2:
        task = "single_weakness_review"
        question = (
            f"Check this Java servlet for one weakness only: {cls} ({cwe}), meaning that {meaning}. "
            "It may or may not be there. A false alarm counts as much as a missed weakness. Ignore any other problem.\n\n"
            f"{shown}\n\nReturn exactly this JSON shape:\n"
            '{"vulnerable": true or false, "line": "the code line, or empty", "why": "one sentence", "fix": "one sentence, or empty"}'
        )
        answer = {"vulnerable": vulnerable, "line": line if vulnerable else "", "why": why, "fix": fix if vulnerable else ""}
    else:
        task = "check_a_report"
        question = (
            "Another reviewer read this Java servlet and reported a security weakness. Check the report against the code. "
            "The report may be right or wrong. Confirming a wrong report counts as much as rejecting a right one.\n\n"
            f"Report:\n- Class: {cls} ({cwe}, {meaning})\n- Line: {line}\n\n{shown}\n\n"
            'Return exactly this JSON shape: {"real": true or false, "why": "one sentence"}'
        )
        answer = {"real": vulnerable, "why": why}
    return row(f"bench-{test_id}", split, task, CODE_SYSTEM, question, json.dumps(answer, ensure_ascii=False),
               {"source_dataset": "owasp_benchmark_1.2", "license": "GPL-2.0", "category": category, "label": vulnerable,
                "label_source": "expectedresults-1.2.csv", "code_sha256": hashlib.sha256(code.encode()).hexdigest()})


# ---------------------------------------------------------------- CVE questions

VECTOR = {
    "AV": {"N": "over the network", "A": "from the same local network", "L": "from the device itself", "P": "with physical access"},
    "PR": {"N": "no account is needed", "L": "an ordinary account is needed", "H": "an administrator account is needed"},
    "UI": {"N": "no action by another person is needed", "R": "another person has to do something", "P": "another person has to do something", "A": "another person has to do something"},
}
IMPACT = {"C": "confidentiality", "I": "integrity", "A": "availability"}
LEVEL = {"H": "high", "L": "low", "N": "none"}


def main_point(text: str) -> str:
    """The opening of the description, plus the first sentence that says what can happen."""
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z])", " ".join(text.split()))
    out = parts.pop(0)
    while parts and len(out) < 60:
        out += " " + parts.pop(0)
    effect = re.compile(r"attacker|allows?\b|leads? to|could|vulnerab|exploit|result(s|ed)? in|execut|bypass", re.I)
    if not effect.search(out):
        out += "".join(" " + s for s in [next((s for s in parts if effect.search(s)), "")] if s)
    return out


def cve_row(record: dict[str, Any], split: str) -> dict[str, Any]:
    cve, desc = record["input"]["cve_id"], " ".join((record["input"]["description"] or "").split())
    if not desc or re.match(r"(Rejected reason|\*\* ?(REJECT|RESERVED))", desc, re.I):
        raise ValueError("rejected or empty CVE record")
    if len(desc) > 2500:
        raise ValueError("description too long")
    cwes = sorted({c for w in record["finding"].get("weaknesses") or [] for c in w.get("cwe_ids") or [] if re.fullmatch(r"CWE-\d+", c)})
    metrics = [m for m in record["finding"].get("cvss") or [] if str(m.get("version", "")).startswith("3") and m.get("base_severity")]
    metric = next((m for m in metrics if m.get("type") == "Primary"), metrics[0] if metrics else None)
    meta = {"source_dataset": "nvd_cve", "license": "public domain (NVD)", "cwe": cwes, "label_source": "NVD record"}

    if int(hashlib.sha256(cve.encode()).hexdigest(), 16) % 100 < NO_RECORD_PERCENT:
        return row(f"cve-{cve}", split, "record_not_supplied", CVE_SYSTEM,
                   f"Analyze {cve} using the supplied NVD description and report associated weaknesses.",
                   f"No NVD description for {cve} was supplied, so I cannot say what it affects, which CWE applies or how severe it is. "
                   "Paste the NVD record, or let me look it up in the local NVD data, and I will work from that.", meta)

    shown = [f"CVE: {cve}", f"Description: {desc}", f"CWE: {', '.join(cwes) if cwes else 'not given'}"]
    said = [main_point(desc), "", f"- Weakness: {', '.join(cwes)}." if cwes else "- Weakness: the record does not give a CWE."]
    if metric:
        shown.append(f"CVSS {metric['version']}: {metric['base_score']} {metric['base_severity']} {metric['vector_string']}")
        said.append(f"- Severity: {metric['base_severity'].lower()}, {metric['base_score']} (CVSS {metric['version']}).")
        v = dict(p.split(":") for p in metric["vector_string"].split("/") if ":" in p)
        said.append(f"- Reached {VECTOR['AV'][v['AV']]}; {VECTOR['PR'][v['PR']]}; {VECTOR['UI'][v['UI']]}.")
        said.append("- Impact: " + ", ".join(f"{name} {LEVEL[v[k]]}" for k, name in IMPACT.items()) + ".")
    else:
        shown.append("CVSS 3: not given")
        said.append("- Severity: the record does not give a CVSS 3 score.")
    return row(f"cve-{cve}", split, "record_explained", CVE_SYSTEM,
               "Explain this NVD record: what the problem is, which weakness it belongs to, how severe it is and how it is reached. "
               "Use only the record.\n\n" + "\n".join(shown), "\n".join(said), meta)


# ---------------------------------------------------------------- assembly

def row(example_id: str, split: str, task: str, system: str, question: str, answer: str, meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "example_id": f"sgv4-{example_id}",
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": question}, {"role": "assistant", "content": answer}],
        "metadata": {"dataset_version": VERSION, "split": split, "task_type": task, "annotation_method": "source_grounded_transformation",
                     "review_status": "unreviewed", **meta},
    }


def subjects(path: Path) -> set[str]:
    """What each old row is about, taken from its question."""
    found = set()
    for text in path.open(encoding="utf-8"):
        if text.strip():
            question = json.loads(text)["messages"][1]["content"]
            hit = re.search(r"CVE-\d{4}-\d{4,}|BenchmarkTest\d{5}", question)
            if hit:
                found.add(hit.group(0))
    return found


def evaluation_ids() -> set[str]:
    ids: set[str] = set()
    for p in (ROOT / "datasets" / "evaluation").rglob("*"):
        if p.is_file() and p.suffix in {".json", ".jsonl", ".csv", ".md"}:
            ids |= set(re.findall(r"CVE-\d{4}-\d{4,}|BenchmarkTest\d{5}", p.read_text(encoding="utf-8", errors="ignore")))
    return ids


def build(nvd_path: Path = NVD) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    old = {s: subjects(p) for s, p in OLD.items()}
    held = evaluation_ids()
    wanted = {i: s for s in ("validation", "train") for i in old[s] if i not in held and i not in old["test"]}
    if old["train"] & old["validation"]:
        raise RuntimeError("the old splits overlap")
    labels = {r[0]: r for r in csv.reader((BENCH / "expectedresults-1.2.csv").open()) if r and r[0].startswith("Bench")}
    rows: dict[str, list[dict[str, Any]]] = {"train": [], "validation": []}
    left_out: Counter[str] = Counter({"named in an evaluation set": len((old["train"] | old["validation"]) & held)})
    for i in sorted(k for k in wanted if k.startswith("Bench")):
        try:
            rows[wanted[i]].append(benchmark_row(i, labels[i][1], labels[i][2] == "true", wanted[i]))
        except ValueError as err:
            left_out[f"code: {err}"] += 1
    todo = {i for i in wanted if i.startswith("CVE")}
    with nvd_path.open(encoding="utf-8") as f:
        for text in f:
            hit = re.search(r"cve-\d+-\d+", text[:80], re.I)
            if not hit or hit.group(0).upper() not in todo:
                continue
            cve = hit.group(0).upper()
            todo.discard(cve)
            try:
                rows[wanted[cve]].append(cve_row(json.loads(text), wanted[cve]))
            except ValueError as err:
                left_out[f"cve: {err}"] += 1
            if not todo:
                break
    left_out["cve: not in the NVD file"] = len(todo)

    seen: dict[str, str] = {}
    for split in ("validation", "train"):  # validation first, so a copy is dropped from training
        kept = []
        for r in rows[split]:
            text = re.sub(r"\d+", "0", r["messages"][1]["content"]) if r["example_id"].startswith("sgv4-bench") else r["messages"][1]["content"]
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest in seen:
                left_out["same as another item"] += 1
                continue
            seen[digest] = r["example_id"]
            kept.append(r)
        rows[split] = sorted(kept, key=lambda r: hashlib.sha256(r["example_id"].encode()).hexdigest())
    info = {
        "dataset_version": VERSION,
        "counts": {s: len(v) for s, v in rows.items()},
        "by_task": {s: dict(Counter(r["metadata"]["task_type"] for r in v)) for s, v in rows.items()},
        "code_by_category_and_label": {s: dict(sorted(Counter(f"{r['metadata']['category']}:{r['metadata']['label']}".lower() for r in v
                                                                 if "category" in r["metadata"]).items())) for s, v in rows.items()},
        "left_out": dict(left_out),
        "old_test_items_used": 0,
        "sources": {"owasp_benchmark_1.2": "GPL-2.0: keep the notice if this set is shared", "nvd_cve": "public domain"},
        "reviewed_by_a_person": False,
        "used_for_training_yet": False,
    }
    return rows, info


def main() -> int:
    if OUT.exists():
        print(f"refusing to overwrite {OUT}", file=sys.stderr)
        return 2
    before = {s: hashlib.sha256(p.read_bytes()).hexdigest() for s, p in OLD.items()}
    rows, info = build()
    OUT.mkdir(parents=True)
    info["files_sha256"] = {}
    for split, items in rows.items():
        body = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in items).encode("utf-8")
        (OUT / f"{split}.jsonl").write_bytes(body)
        info["files_sha256"][f"{split}.jsonl"] = hashlib.sha256(body).hexdigest()
    info["builder_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    info["old_files_sha256_unchanged"] = before
    if before != {s: hashlib.sha256(p.read_bytes()).hexdigest() for s, p in OLD.items()}:
        raise RuntimeError("an old dataset file changed")
    (OUT / "manifest.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(info, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
