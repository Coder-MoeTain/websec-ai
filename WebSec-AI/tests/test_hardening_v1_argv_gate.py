"""Argv-prefix authorization gate tests. No commands are executed."""

from __future__ import annotations

from research.hardening_v1.argv_gate import evaluate_command, simple_commands

ALLOW = [["git", "status"], ["python", "-m", "pytest"], ["ls"]]
DENY = [["nmap"], ["sqlmap"], ["rm", "-rf"]]
ASK = [["curl"]]


def test_plain_allowed_prefix() -> None:
    d = evaluate_command("git status --short", allow_prefixes=ALLOW, deny_prefixes=DENY)
    assert d.decision == "allow"
    assert d.prefix == "git status"


def test_allow_does_not_inherit_through_pipeline() -> None:
    d = evaluate_command("git status | nmap localhost", allow_prefixes=ALLOW, deny_prefixes=DENY)
    # nmap is denied, and it is found even though the line starts with an allow.
    assert d.decision == "deny"
    assert d.matched_rule == "nmap"


def test_allow_does_not_inherit_through_redirection() -> None:
    d = evaluate_command("ls > /etc/passwd", allow_prefixes=ALLOW, deny_prefixes=DENY)
    assert d.decision == "ask"
    assert d.reason == "compound_command_no_allow_inheritance"


def test_wrapper_does_not_launder_denied_command() -> None:
    for line in (
        "sudo nmap 127.0.0.1",
        "env FOO=bar nmap 127.0.0.1",
        "timeout 5 nmap 127.0.0.1",
        "xargs nmap < hosts.txt",
    ):
        d = evaluate_command(line, allow_prefixes=ALLOW, deny_prefixes=DENY)
        assert d.decision == "deny", line
        assert d.matched_rule == "nmap"


def test_sh_c_inner_command_is_inspected() -> None:
    d = evaluate_command('sh -c "sqlmap -u http://x"', allow_prefixes=ALLOW, deny_prefixes=DENY)
    assert d.decision == "deny"
    assert d.matched_rule == "sqlmap"


def test_substitution_blocks_allow() -> None:
    d = evaluate_command("ls $(whoami)", allow_prefixes=ALLOW, deny_prefixes=DENY)
    assert d.decision == "ask"
    assert d.compound is True


def test_deny_beats_ask_and_allow() -> None:
    d = evaluate_command("rm -rf /", allow_prefixes=ALLOW, deny_prefixes=DENY, ask_prefixes=ASK)
    assert d.decision == "deny"
    assert d.matched_rule == "rm -rf"


def test_ask_prefix_matches() -> None:
    d = evaluate_command("curl http://127.0.0.1:3000", allow_prefixes=ALLOW, deny_prefixes=DENY, ask_prefixes=ASK)
    assert d.decision == "ask"
    assert d.matched_rule == "curl"


def test_unknown_command_defaults_to_ask() -> None:
    d = evaluate_command("whoami", allow_prefixes=ALLOW, deny_prefixes=DENY)
    assert d.decision == "ask"
    assert d.reason == "no_matching_allow"


def test_unbalanced_quotes_fail_closed() -> None:
    d = evaluate_command('echo "unterminated', allow_prefixes=ALLOW)
    assert d.decision == "unparsed"


def test_simple_commands_splits_pipeline() -> None:
    cmds, compound, ok = simple_commands("cat a.txt | grep x | wc -l")
    assert ok is True
    assert compound is True
    assert cmds[0][0] == "cat" and cmds[-1][0] == "wc"
