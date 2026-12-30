"""Split an Express project into reviewable pieces: one per route, middleware or setup block.

Reads files only. Expects semicolon-terminated top-level statements.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

_PAIRS = {"(": ")", "[": "]", "{": "}"}
_ROUTE = re.compile(r"^\w+\.(get|post|put|patch|delete|all)\(\s*([\"'`])(.+?)\2")
_FUNCTION = re.compile(r"^(?:async\s+)?function\s+(\w+)\s*(\()")
_ARROW = re.compile(r"^(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|\w+\s*=>)")
_REQUIRE = re.compile(r"^(?:const|let|var)\s+(\{[^}]*\}|\w+)\s*=\s*require\(\s*[\"']([^\"']+)[\"']\s*\)")
_SKIP = re.compile(r"^(module\.exports|exports\.|require\(|[\"']use strict|(?:const|let|var)\s+\w+\s*=\s*express(\.Router)?\(\))")
_RENDER = re.compile(r"\.render\(\s*[\"']([\w/.-]+)[\"']")
_RAW_OUTPUT = re.compile(r"<%-(?!\s*include\b)(.*?)%>")
MAX_HELPER_CHARS = 6000

Transform = Callable[[str, str], str]  # (file text, file suffix) -> text


@dataclass(frozen=True)
class Unit:
    unit_id: str  # "<file>::<name>"
    file: str
    name: str
    code: str
    template: str = ""

    @property
    def text(self) -> str:
        parts = [f"```js\n{self.code}\n```"]
        if self.template:
            parts.append(f"Template lines used by this handler:\n```html\n{self.template}\n```")
        return "\n\n".join(parts)


@dataclass
class _File:
    rel: str
    functions: dict[str, str] = field(default_factory=dict)
    imports: dict[str, str] = field(default_factory=dict)
    statements: list[str] = field(default_factory=list)


def _skip_token(text: str, i: int) -> int:
    """Index just past the string, template, comment or regex starting at i, or i if there is none."""
    c = text[i]
    if text.startswith("//", i):
        end = text.find("\n", i)
        return len(text) if end < 0 else end
    if text.startswith("/*", i):
        return text.index("*/", i) + 2
    if c == "/":
        before = text[:i].rstrip()
        if before and before[-1] not in "(,=:[!&|?{};" and not before.endswith("return"):
            return i  # division
        in_class = False
        for j in range(i + 1, len(text)):
            if text[j - 1] == "\\" and text[j - 2] != "\\":
                continue
            if text[j] == "[":
                in_class = True
            elif text[j] == "]":
                in_class = False
            elif text[j] == "/" and not in_class:
                return j + 1
        raise ValueError("unterminated regex")
    if c not in "\"'`":
        return i
    i += 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif c == "`" and text.startswith("${", i):
            i = match_bracket(text, i + 1)
        elif text[i] == c:
            return i + 1
        else:
            i += 1
    raise ValueError("unterminated string")


def match_bracket(text: str, i: int) -> int:
    """Index just past the bracket that closes the one at i."""
    stack = [_PAIRS[text[i]]]
    i += 1
    while i < len(text):
        j = _skip_token(text, i)
        if j != i:
            i = j
            continue
        if text[i] in _PAIRS:
            stack.append(_PAIRS[text[i]])
        elif text[i] == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    raise ValueError("unbalanced brackets")


def strip_comments(text: str) -> str:
    """Remove comments. They can mislead the reviewer or carry planted instructions."""
    out, i = "", 0
    while i < len(text):
        j = _skip_token(text, i)
        if j == i:
            out += text[i]
            i += 1
        elif text.startswith(("//", "/*"), i):
            i = j
            if not out.rpartition("\n")[2].strip() and text[i : i + 1] == "\n":
                out = out.rstrip(" \t")
                i += 1
        else:
            out += text[i:j]
            i = j
    return re.sub(r"\n{3,}", "\n\n", "\n".join(line.rstrip() for line in out.splitlines())).strip() + "\n"


def split_statements(text: str) -> list[str]:
    out, i = [], 0
    while i < len(text):
        if text[i].isspace() or text[i] == ";":
            i += 1
            continue
        start, is_function = i, bool(_FUNCTION.match(text[i : i + 200]))
        while i < len(text):
            j = _skip_token(text, i)
            if j != i:
                i = j
            elif text[i] in _PAIRS:
                closes_function = is_function and text[i] == "{"
                i = match_bracket(text, i)
                if closes_function:
                    break
            else:
                i += 1
                if text[i - 1] == ";":
                    break
        out.append(text[start:i].strip())
    return out


def _parse(root: Path, path: Path, transform: Transform | None) -> _File:
    rel = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    text = strip_comments(text)
    text = transform(text, path.suffix) if transform else text
    parsed = _File(rel)
    for statement in split_statements(text):
        found = _REQUIRE.match(statement)
        if found:
            names, target = found.groups()
            local = (path.parent / target).resolve()
            if target.startswith("."):
                local = local if local.suffix == ".js" else local.with_name(local.name + ".js")
                if local.is_file() and root in local.parents:
                    for name in re.findall(r"\w+", names):
                        parsed.imports[name] = local.relative_to(root).as_posix()
            continue
        named = _FUNCTION.match(statement) or _ARROW.match(statement)
        if named:
            parsed.functions[named.group(1)] = statement
        elif not _SKIP.match(statement):
            parsed.statements.append(statement)
    return parsed


def _helpers(code: str, file: _File, files: dict[str, _File]) -> list[str]:
    """Source of the project functions this code calls directly."""
    out, used = [], 0
    for name in dict.fromkeys(re.findall(r"(?<![\w.])(\w+)\(", code)):
        source = file.functions.get(name)
        if source is None and name in file.imports:
            source = files[file.imports[name]].functions.get(name) if file.imports[name] in files else None
        if source and source != code and used + len(source) <= MAX_HELPER_CHARS:
            out.append(source)
            used += len(source)
    return out


def _template(code: str, views: Path, transform: Transform | None) -> str:
    """Template lines that print values without escaping, and the lines defining those values."""
    keep: list[str] = []
    for view in dict.fromkeys(_RENDER.findall(code)):
        path = (views / f"{view}.ejs").resolve()
        if views not in path.parents or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        lines = re.sub(r"<!--.*?-->|<%#.*?%>", "", transform(text, path.suffix) if transform else text, flags=re.S).splitlines()
        for line in lines:
            for expression in _RAW_OUTPUT.findall(line):
                for name in re.findall(r"(?<![\w.])([A-Za-z_]\w*)", expression):
                    keep += [d.strip()[:200] for d in lines if re.search(rf"\b(?:const|let|var)\s+{name}\s*=", d) and d != line]
                keep.append(line.strip()[:400])
    return "\n".join(dict.fromkeys(keep))


def discover_units(
    root: Path,
    *,
    transform: Transform | None = None,
    helper_only: tuple[str, ...] = (),
) -> list[Unit]:
    """All reviewable pieces under root. Files in helper_only are used for context but not reviewed."""
    root = root.resolve()
    files = {
        f.rel: f
        for f in (_parse(root, p, transform) for p in sorted(root.rglob("*.js")) if not {"node_modules", "public"} & set(p.parts))
    }
    units: list[Unit] = []

    def add(file: _File, name: str, code: str) -> None:
        full = "\n\n".join([*_helpers(code, file, files), code])
        units.append(Unit(f"{file.rel}::{name}", file.rel, name, full, _template(code, root / "views", transform)))

    for file in files.values():
        if file.rel in helper_only:
            continue
        short: list[str] = []
        for name, code in file.functions.items():
            head = code[: match_bracket(code, code.index("("))] if "(" in code else ""
            if re.search(r"\bnext\b", head):
                add(file, f"function {name}", code)
        for n, statement in enumerate(file.statements):
            route = _ROUTE.match(statement)
            if route and ("=>" in statement or "function" in statement):
                add(file, f"{route.group(1).upper()} {route.group(3)}", statement)
            elif statement.count("\n") >= 2:
                add(file, f"block {n}: {statement.splitlines()[0][:40]}", statement)
            elif "(" in statement:  # plain constants need no review
                short.append(statement)
        if short:
            add(file, "short setup lines", "\n".join(short))
    return units
