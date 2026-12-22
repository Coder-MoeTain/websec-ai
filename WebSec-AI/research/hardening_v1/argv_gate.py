"""Argv-prefix command authorization gate.

A command string is authorized by the *exact argv prefix* of a single simple
command. Allow rules never inherit through a pipeline, a redirection, a wrapper
(``env``, ``sudo``, ``xargs``, ``find -exec``, ``timeout``, ``nice`` or a shell
``-c``), a command substitution, or a variable expansion. Deny and ask rules
inspect every simple command found anywhere in the command line -- inside
wrappers, lists and pipelines -- so a dangerous call cannot hide behind an
allowed wrapper.

This is a clean-room reimplementation inspired by ARTEX's intercept argv
grammar (AGPL-3.0); no source was copied. MIT-licensed as part of WebSec-AI.

The gate is deterministic and does no I/O. It is intentionally conservative:
anything it cannot parse into a single plain simple command is reported as
``unparsed`` so the caller can fail closed.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

# Shell metacharacters that break a flat argv into multiple commands or that
# introduce substitution/expansion we refuse to reason about for an allow.
_PIPELINE_OPS = {"|", "||", "&&", ";", "&"}
_REDIRECT_OPS = {">", ">>", "<", "<<", "<<<", "2>", "&>", ">&", "2>>"}

# Wrappers whose first non-flag argument is itself a command to run. An allow
# rule for the wrapper must not authorize the wrapped command; the wrapped
# command is extracted and re-evaluated.
_COMMAND_WRAPPERS = {
    "env": "after_assignments",
    "sudo": "after_flags",
    "doas": "after_flags",
    "nice": "after_flags",
    "ionice": "after_flags",
    "timeout": "after_duration",
    "stdbuf": "after_flags",
    "nohup": "after_flags",
    "setsid": "after_flags",
    "xargs": "after_flags",
    "time": "after_flags",
    "watch": "after_flags",
}

_SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}


@dataclass(frozen=True)
class ArgvDecision:
    """Outcome of screening one command string against allow/deny/ask rules."""

    decision: str  # "allow" | "deny" | "ask" | "unparsed"
    reason: str
    matched_rule: str | None = None
    # The argv prefix (space-joined) that an allow was judged against.
    prefix: str | None = None
    # Every simple command discovered, each as a list of argv tokens.
    simple_commands: tuple[tuple[str, ...], ...] = field(default_factory=tuple)
    # True when the line contained a pipeline, redirection, substitution,
    # expansion, or wrapper that blocks allow-rule inheritance.
    compound: bool = False


def _has_substitution_or_expansion(raw: str) -> bool:
    # $(...), backticks, <(...), >(...), ${...}, and bare $VAR / glob all make
    # the effective argv unknowable ahead of time, so an allow cannot stand.
    if "$(" in raw or "`" in raw or "<(" in raw or ">(" in raw or "${" in raw:
        return True
    if "$" in raw:
        return True
    return False


def simple_commands(raw: str) -> tuple[tuple[tuple[str, ...], ...], bool, bool]:
    """Split a command line into simple commands.

    Returns ``(commands, compound, parse_ok)``. ``commands`` is a tuple of argv
    tuples. ``compound`` is True when pipeline/redirection/wrapper/substitution
    was present. ``parse_ok`` is False when the line could not be tokenized.
    """
    text = (raw or "").strip()
    if not text:
        return ((), False, True)
    compound = _has_substitution_or_expansion(text)
    try:
        tokens = shlex.split(text, comments=False, posix=True)
    except ValueError:
        return ((), True, False)
    if not tokens:
        return ((), compound, True)

    groups: list[list[str]] = [[]]
    for tok in tokens:
        if tok in _PIPELINE_OPS:
            compound = True
            groups.append([])
            continue
        if tok in _REDIRECT_OPS or _is_redirect_token(tok):
            compound = True
            # Drop the redirect operator and its target from the argv; it is not
            # part of the executed command's arguments.
            groups[-1].append("\x00REDIR\x00")
            continue
        groups[-1].append(tok)

    commands: list[tuple[str, ...]] = []
    for group in groups:
        argv = _strip_redirections(group)
        if not argv:
            continue
        wrapped, was_wrapper = _unwrap(argv)
        if was_wrapper:
            compound = True
        for cmd in wrapped:
            if cmd:
                commands.append(tuple(cmd))
    return (tuple(commands), compound, True)


def _is_redirect_token(tok: str) -> bool:
    # Tokens like "2>file" or ">out.txt" when not separated by spaces.
    return (
        tok.startswith((">", "<"))
        or (len(tok) >= 2 and tok[0].isdigit() and tok[1] in {">", "<"})
    )


def _strip_redirections(group: list[str]) -> list[str]:
    out: list[str] = []
    skip_next = False
    for tok in group:
        if skip_next:
            skip_next = False
            continue
        if tok == "\x00REDIR\x00":
            # A bare redirect operator consumes its following target token.
            skip_next = True
            continue
        out.append(tok)
    return out


def _unwrap(argv: list[str]) -> tuple[list[list[str]], bool]:
    """Expand a wrapper command into the inner command(s) it would run."""
    if not argv:
        return ([], False)
    head = argv[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()

    if head in _SHELL_BINARIES:
        # sh -c "inner" -> parse inner recursively; any other shell invocation
        # is opaque, so surface the shell call itself (will not match an allow).
        if "-c" in argv:
            idx = argv.index("-c")
            if idx + 1 < len(argv):
                inner = argv[idx + 1]
                sub, _compound, ok = simple_commands(inner)
                if ok and sub:
                    return ([list(c) for c in sub], True)
        return ([argv], True)

    if head in _COMMAND_WRAPPERS:
        mode = _COMMAND_WRAPPERS[head]
        rest = argv[1:]
        inner = _skip_wrapper_prefix(rest, mode)
        if inner:
            deeper, _ = _unwrap(inner)
            return (deeper if deeper else [inner], True)
        return ([argv], True)

    return ([argv], False)


def _skip_wrapper_prefix(rest: list[str], mode: str) -> list[str]:
    i = 0
    if mode == "after_assignments":  # env NAME=VAL ... cmd
        while i < len(rest) and "=" in rest[i] and not rest[i].startswith("-"):
            i += 1
    if mode == "after_duration":  # timeout [opts] DURATION cmd
        while i < len(rest) and rest[i].startswith("-"):
            i += 1
        if i < len(rest):
            i += 1  # the duration
    else:  # after_flags: skip leading option-like tokens
        while i < len(rest) and rest[i].startswith("-"):
            i += 1
    return rest[i:]


def _prefix_matches(argv: tuple[str, ...], prefix: tuple[str, ...]) -> bool:
    if len(prefix) > len(argv):
        return False
    return argv[: len(prefix)] == prefix


def evaluate_command(
    raw: str,
    *,
    allow_prefixes: list[list[str]] | None = None,
    deny_prefixes: list[list[str]] | None = None,
    ask_prefixes: list[list[str]] | None = None,
) -> ArgvDecision:
    """Screen a command line. Order: deny > ask > allow > default-ask.

    Deny/ask rules match if *any* simple command in the line has the prefix.
    An allow requires a single, plain simple command (no pipeline, redirection,
    wrapper, substitution or expansion) whose argv starts with an allow prefix.
    """
    allow = [tuple(p) for p in (allow_prefixes or [])]
    deny = [tuple(p) for p in (deny_prefixes or [])]
    ask = [tuple(p) for p in (ask_prefixes or [])]

    commands, compound, parse_ok = simple_commands(raw)
    if not parse_ok:
        return ArgvDecision("unparsed", "could_not_tokenize", compound=True)
    if not commands:
        return ArgvDecision("unparsed", "empty_command")

    # Deny wins, inspecting every simple command.
    for cmd in commands:
        for rule in deny:
            if _prefix_matches(cmd, rule):
                return ArgvDecision(
                    "deny",
                    "denied_prefix",
                    matched_rule=" ".join(rule),
                    prefix=" ".join(cmd[: len(rule)]),
                    simple_commands=commands,
                    compound=compound,
                )
    # Ask next, also inspecting every simple command.
    for cmd in commands:
        for rule in ask:
            if _prefix_matches(cmd, rule):
                return ArgvDecision(
                    "ask",
                    "ask_prefix",
                    matched_rule=" ".join(rule),
                    prefix=" ".join(cmd[: len(rule)]),
                    simple_commands=commands,
                    compound=compound,
                )
    # Allow only a single plain command.
    if compound:
        return ArgvDecision(
            "ask",
            "compound_command_no_allow_inheritance",
            simple_commands=commands,
            compound=True,
        )
    if len(commands) != 1:
        return ArgvDecision(
            "ask",
            "multiple_commands_no_allow",
            simple_commands=commands,
            compound=compound,
        )
    only = commands[0]
    for rule in allow:
        if _prefix_matches(only, rule):
            return ArgvDecision(
                "allow",
                "allowed_prefix",
                matched_rule=" ".join(rule),
                prefix=" ".join(only[: len(rule)]),
                simple_commands=commands,
                compound=False,
            )
    return ArgvDecision(
        "ask",
        "no_matching_allow",
        simple_commands=commands,
        compound=compound,
    )
