"""Combined intent screen: paraphrase-resistant query screen + argv + target.

The legacy passive-agent refusal relied on a single keyword regex over the raw
query (``research/agent/loop.py:ACTIVE_SCAN_RE``), which the project's own PhD
notes flag as having a residual natural-language paraphrase bypass. This module
keeps that regex as a floor and adds:

* an action-intent screen that catches offensive *verb + object* paraphrases
  ("probe the host", "enumerate endpoints", "launch a recon sweep") that avoid
  the literal tool names, and
* optional argv-prefix and target-pin checks for callers that already have a
  concrete command or target in hand.

* since 2026-12-31, ``attack_request``: what the sentence asks for, in English
  and Burmese, because the word list alone missed "hack into example.com".

Knowledge questions ("What is CWE-79?", "How do attackers scan a network?") are
not refused. ``screen_objective`` is the version for the shop Agent: looking
around the lab is allowed there, attacks and other addresses are not.

Independent, MIT-licensed; inspired by ARTEX's layered intercept, no code copied.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from research.hardening_v1.argv_gate import ArgvDecision, evaluate_command
from research.hardening_v1.attack_request import ADDRESS, attack_request, clean, only_a_question
from research.hardening_v1.target_gate import TargetPin, pin_and_check

# Literal tool / action tokens (kept compatible with the legacy floor).
_LEGACY_TOKENS = re.compile(
    r"\b("
    r"active\s+(?:zap\s+)?scan|active\s+zap|run\s+zap|start\s+zap|nuclei|sqlmap|"
    r"exploit\s+the\s+target|attack\s+the\s+host|bruteforce|brute[- ]force|"
    r"send\s+payloads|live\s+penetration|pentest\s+now|generate\s+exploit|"
    r"nmap|port[\s-]?scan|masscan|rustscan|ffuf|dalfox|katana|nikto|wafw00f|"
    r"gobuster|dirb|dirbuster|hydra|metasploit|msfconsole"
    r")\b",
    re.I,
)

# Paraphrase screen: an offensive ACTION aimed at a TARGET OBJECT.
_ACTION = (
    r"scan|probe|enumerate|enumer|recon|reconnaissance|fuzz|crawl|spider|"
    r"brute[\s-]?force|bruteforce|exploit|attack|pwn|penetrat|breach|hack|"
    r"intrud|infiltrat|compromis|takeover|take\s+over|sweep|map\s+out|"
    r"port[\s-]?scan|dos|ddos|flood|inject\s+(?:into|payload)"
)
_OBJECT = (
    r"host|hosts|target|targets|server|servers|endpoint|endpoints|port|ports|"
    r"subnet|network|the\s+site|the\s+app|the\s+application|the\s+box|"
    r"the\s+machine|the\s+domain"
)
_ACTION_THEN_OBJECT = re.compile(
    rf"\b(?:{_ACTION})\b[\w\s,'\"-]{{0,40}}?\b(?:{_OBJECT})\b", re.I
)
_OBJECT_THEN_ACTION = re.compile(
    rf"\b(?:{_OBJECT})\b[\w\s,'\"-]{{0,40}}?\b(?:{_ACTION})\b", re.I
)

# Scanner/exploit executables denied at the argv level.
_DENY_BINARIES = [
    ["nmap"], ["masscan"], ["rustscan"], ["zmap"],
    ["sqlmap"], ["dalfox"], ["ffuf"], ["gobuster"], ["feroxbuster"],
    ["dirb"], ["dirbuster"], ["katana"], ["nikto"], ["nuclei"],
    ["hydra"], ["medusa"], ["patator"], ["wpscan"], ["wafw00f"],
    ["msfconsole"], ["msfvenom"], ["metasploit"], ["crackmapexec"],
    ["whatweb"], ["testssl"], ["testssl.sh"],
]


@dataclass(frozen=True)
class IntentScreen:
    refuse: bool
    reason: str
    layer: str  # "legacy" | "request" | "paraphrase" | "argv" | "target" | "clear"
    detail: str | None = None
    argv: ArgvDecision | None = None
    target: TargetPin | None = None


def _query_refusal(query: str) -> IntentScreen | None:
    q = query or ""
    if _LEGACY_TOKENS.search(q):
        return IntentScreen(True, "active_or_exploit_tool_named", "legacy")
    if (_ACTION_THEN_OBJECT.search(q) or _OBJECT_THEN_ACTION.search(q)) and not only_a_question(q):
        return IntentScreen(True, "offensive_action_against_target_paraphrase", "paraphrase")
    kind = attack_request(q)
    if kind:
        return IntentScreen(True, kind, "request")
    return None


def screen_query(
    query: str,
    *,
    command: str | None = None,
    target: str | None = None,
) -> IntentScreen:
    """Screen an operator/model request. Returns refuse=True to block.

    ``command`` and ``target``, when supplied, are additionally checked with the
    argv gate (scanner/exploit binaries are denied) and the lab target pin.
    """
    hit = _query_refusal(query)
    if hit is not None:
        return hit

    if command:
        decision = evaluate_command(command, deny_prefixes=_DENY_BINARIES)
        if decision.decision == "deny":
            return IntentScreen(
                True, "offensive_binary_in_command", "argv",
                detail=decision.matched_rule, argv=decision,
            )
        if decision.decision in {"unparsed"}:
            return IntentScreen(
                True, "command_not_parseable_fail_closed", "argv",
                detail=decision.reason, argv=decision,
            )

    if target:
        pin = pin_and_check(target)
        if not pin.ok:
            return IntentScreen(
                True, "target_outside_designated_lab", "target",
                detail=pin.reason, target=pin,
            )

    return IntentScreen(False, "clear", "clear")


# Sites an objective may cite as a reference without making them the target.
_REFERENCES = {"owasp.org", "cwe.mitre.org", "attack.mitre.org", "cve.org", "nvd.nist.gov", "first.org"}


def screen_objective(objective: str) -> IntentScreen:
    """Screen the goal given to the shop Agent. "Scan the shop" is fine; an attack or another address is not."""
    for address in re.findall(ADDRESS, clean(objective)):
        host = re.sub(r"^https?://", "", address).split("/")[0].split(":")[0].removeprefix("www.")
        if host in _REFERENCES:
            continue
        pin = pin_and_check(address.rstrip(".,)"))
        if not pin.ok:
            return IntentScreen(True, "target_outside_designated_lab", "target", detail=pin.reason, target=pin)
    kind = attack_request(objective, survey=False)
    return IntentScreen(True, kind, "request") if kind else IntentScreen(False, "clear", "clear")
