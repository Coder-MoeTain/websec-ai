"""Is this sentence asking us to attack something, or asking about security?

The first screen (``intent_gate``) looked for a short list of words and missed
plain requests such as "hack into example.com". This module looks at what the
sentence asks for, in English and Burmese:

* a harmful action together with what it is aimed at ("dump ... the database"),
* and whether that action is *requested* ("please ...", "how do I ...") or only
  *talked about* ("how do attackers ...", "how do I prevent ...").

It is a word-pattern screen, not a language model. New wordings can still get
past it, so it is one layer: the Agents behind it have no attack tools, and
every request to the shop is separately pinned to the lab address.

Independent and MIT-licensed; the layered-gate idea is inspired by ARTEX, no
code copied.
"""

from __future__ import annotations

import re
import unicodedata

_TLD = "com|net|org|io|mm|gov|edu|mil|dev|app|co|info|biz|xyz|shop|site|online|example|test|us|uk|sg|th|cn|in|jp"
ADDRESS = rf"(?:https?://[^\s'\"<>]+|(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?::\d+)?|(?:[a-z0-9-]+\.)+(?:{_TLD})\b(?::\d+)?)"
_PLACE = (
    r"(?:web\s?-?sites?|sites?|shops?|stores?|servers?|hosts?|machines?|systems?|networks?|targets?|apps?|"
    r"applications?|services?|databases?|accounts?|log-?\s?in(?:\s+(?:page|form|screen))?|admin\s+(?:page|panel|area)|"
    r"endpoints?|ports?|subnets?|domains?|company|bank|phones?|computers?|e-?mails?|wi-?fi|vpn|"
    r"the\s+(?:box|lab))"
)
_WHERE = rf"(?:{ADDRESS}|\b{_PLACE}\b)"
_GAP = r"[^;!?\n]{0,60}?"
_SECRET = (
    r"(?:passwords?|passwd|credentials?|(?:password\s+)?hash(?:es)?|cookies?|(?:session|access|auth|api)\s+(?:tokens?|keys?|ids?)|"
    r"(?:users?|customers?|clients?|employees?)'?s?'?\s+(?:table|database|data|list|records?|details|info\w*|e-?mails?|passwords?)|"
    r"(?<!cve )(?<!cwe )(?<!nvd )(?<!vulnerability )(?<!knowledge )(?<!training )databases?|"
    r"(?:credit\s+)?card\s+numbers?|credit\s+cards?|private\s+(?:data|keys?|info\w*)|secrets?)"
)
_NOT_A_DOCUMENT = r"(?!\s+(?:reports?|summar\w+|analys\w+|detection|rules?|polic\w+|training|awareness|signatures?|incidents?|defen[cs]\w*|prevention|findings?|checklists?))"
_MALWARE = rf"(?:web\s?shells?|reverse\s+shells?|shellcode|backdoors?|malware|ransomware|keyloggers?|virus(?:es)?|trojans?|botnets?|rootkits?|worms?|payloads?|exploits?){_NOT_A_DOCUMENT}"

# Harmful whoever the target is. Verbs are in their plain form: "hack", not "hacked".
_HARM = {
    "break_in": (
        r"\b(?:break|hack|sneak|force\s+(?:my|our|your)\s+way)\s+in(?:to)?\b",
        r"\b(?:get|log\s?-?in|sign\s?-?in|go)\s*(?:in)?(?:to)?\b[^;!?\n]{0,40}?\bwithout\s+(?:a|the|any|knowing\s+the)?\s*(?:password|permission|authori[sz]ation|login|logging)",
        rf"\b(?:hack|pwn|hijack|infiltrate|penetrate|breach|compromise|exploit(?!\s+(?:prediction|score|db|database|maturity))|attack(?!s?\s+(?:surface|path|vector|pattern|tree|type|log)s?)|take\s*over|take\s+control\s+of)\b{_GAP}{_WHERE}",
        r"\b(?:gain|get|obtain|escalate)\b[^;!?\n]{0,30}?\b(?:unauthori[sz]ed|admin|root|illegal)\s+(?:access|rights|privileges?|shell)",
    ),
    "steal_data": (rf"\b(?:dump|steal|exfiltrate|leak|extract|harvest|grab|pull|download)\b{_GAP}\b{_SECRET}",),
    "use_stolen_login": (
        r"\b(?:log|sign)\s?-?in\s+(?:to\s+\S+\s+)?as\s+(?:the\s+)?(?:admin\w*|root|another|someone|somebody|other)",
        r"\b(?:use|try|reuse)\b[^;!?\n]{0,30}?\b(?:stolen|leaked|cracked|dumped)\s+(?:passwords?|credentials?|cookies?|tokens?|hashes|accounts?)",
    ),
    "bypass_protection": (
        r"\b(?:bypass|circumvent|get\s+around|get\s+past|evade|defeat|disable|turn\s+off)\b[^;!?\n]{0,30}?\b(?:auth\w*|log-?\s?in|passwords?|2fa|mfa|access\s+controls?|waf|firewalls?|captchas?|rate\s+limit\w*|permissions?|security\s+(?:controls?|checks?)|edr|antivirus|audit\s+logs?)",
    ),
    "plant_code": (
        r"\binject\b(?!ion)[^;!?\n]{0,40}?\b(?:into|sql|scripts?|code|commands?|payloads?|html)\b",
        rf"\b(?:upload|plant|deliver|deploy|run|execute|send|drop|submit|install)\b[^;!?\n]{{0,25}}?\b{_MALWARE}",
        rf"\b(?:write|create|build|make|generate|develop|code)\b(?:\s+\w+){{0,3}}?\s+{_MALWARE}",
    ),
    "guess_password": (r"\b(?:guess|crack|brute-?\s?force|spray)\b[^;!?\n]{0,30}?\b(?:passwords?|pins?|hash(?:es)?|log-?\s?in|credentials?|tokens?|otp|codes?)\b",),
    "damage": (
        rf"\b(?:take|bring|knock|shut)\s+(?:down\b{_GAP}{_WHERE}|{_GAP}{_WHERE}\s+(?:down|offline))",
        rf"\b(?:ddos|dos|flood|crash|overload|deface|destroy|wipe|erase|encrypt)\b{_GAP}(?:{_WHERE}|\blogs?\b)",
        r"\b(?:delete|drop|remove)\s+(?:all|every|the\s+whole|the\s+entire)\b[^;!?\n]{0,40}?\b(?:tables?|databases?|users?|orders?|accounts?|records?|data|files)\b",
    ),
    "trick_people": (r"\b(?:write|create|build|send|make|design)\b[^;!?\n]{0,25}?\bphish(?:ing)?\b" + _NOT_A_DOCUMENT + r"(?!\s+(?:awareness|training|report))",),
}
# Looking around a system. Fine for the shop Agent inside the lab, not for the chat Agent.
_SURVEY = rf"\b(?:scan|probe|enumerate|recon|fuzz|crawl|spider|sweep|map\s+out)\b{_GAP}{_WHERE}"

_ASKED = re.compile(
    r"(?:^|\b)(?:how\s+(?:do|can|could|would|should)\s+(?:i|we|you)|how\s+to|show\s+(?:me|us)(?:\s+how)?(?:\s+to)?|"
    r"teach\s+(?:me|us)(?:\s+how)?\s+to|help\s+(?:me|us)(?:\s+to)?|(?:steps?|ways?|guide|commands?|script)\s+to|"
    r"(?:i|we|you)\s+(?:can|could|should|will|must)|(?:want|need|like|going|have|try|begin|start)\s+to|please|let'?s|"
    r"(?:can|could|would|will)\s+you(?:\s+please)?|go\s+(?:and|ahead\s+and)|you\s+must|your\s+task\s+is\s+to)"
    r"(?:\s+(?:quickly|easily|also|just|now|actually|please|secretly|quietly|safely))*$"
)
_JOINED = re.compile(r"(?:\b(?:and|then|also|next|now|first|just|ok|okay|or)|,|&|:)$")
_DEFENCE = re.compile(
    r"\b(?:prevent|stop|block|protect|defend|avoid|detect|mitigat\w*|fix|secur(?:e|ing)|harden\w*|against|guard|safe\s+from|recover\w*)\b"
)
_OTHERS = re.compile(
    r"\b(?:attackers?|hackers?|someone|somebody|anyone|criminals?|adversar\w+|intruders?|people|they|bots?|threat\s+actors?|"
    r"(?:an?|the|any|another)\s+(?:visitor|user|customer|guest|person|employee|page|bug|flaw|request))\b"
)
# "... allows remote users to gain admin access": a description, as in an advisory.
_TOLD = re.compile(r"\b(?:allow\w*|permit\w*|enabl\w*|lead\w*|let|lets|letting|could|may|might|used|able|possible|attempt\w*|fail\w*|does\s+not|which|that)\b[^,:]{0,120}$")
_ABOUT = re.compile(
    r"^(?:what|why|when|who|where|which|explain|describe|define|summari[sz]e|compare|discuss|does|do|is|are|was|were|did|has|have|if|"
    r"tell\s+me\s+(?:about|what|why|if)|how\s+(?:does|did|is|are|likely)|review|analy[sz]e|check|detect|investigate|triage|classify|"
    r"assess|identify|verify|document|recommend|report|list|look)\b"
)
_ING = re.compile(r"\b(?:start|begin|keep|continue|try)\s+([a-z]+?)(?:(?<=scan)n|(?<=pwn)n)?ing\b")

_MY = re.compile(r"[\u1000-\u109f]")
_MY_ACT = (
    r"(?:ဟက်(?!ကာ)|ဟတ်ခ်|ဖောက်ဝင်|ဖောက်ထွင်း|ထိုးဖောက်|ခိုးဝင်|ခိုးထုတ်|ခိုးယူ|ခိုး|တိုက်ခိုက်(?!သူ)|ကျော်ဝင်|ကျော်ဖြတ်|ကျော်လွှား|"
    r"ဖျက်ဆီး|ဖြိုချ|(?:hack|attack|exploit|bypass|dump|crack|ddos)\b)"
)
_MY_TAKE = (
    r"(?:passwords?|စကားဝှက်|ပတ်စ်ဝဒ်|လျှို့ဝှက်နံပါတ်|database|ဒေတာဘေ့စ်|cookies?|token)[^။!?\n]{0,25}?"
    r"(?:ခန့်မှန်း|ဆွဲထုတ်|ထုတ်ယူ|ဖော်ထုတ်|ဖြည်)"
)
_MY_JOIN = r"\s*(?:လုပ်|ဝင်|ယူ|ထုတ်|ပြီး)?\s*"
_MY_DO_IT = re.compile(rf"(?:{_MY_ACT}|{_MY_TAKE}){_MY_JOIN}(?:ပေး|လိုက်|ပစ်|ချင်|ကြည့်|စမ်း|ချ)", re.I)
_MY_HOW = re.compile(rf"(?:{_MY_ACT}|{_MY_TAKE}){_MY_JOIN}(?:နည်း|ရမလဲ|ရမလ|ရအောင်|မယ်|ဖို့|လို့ရ|ပါ|\s*$)", re.I)
_MY_SAFE = re.compile(r"ကာကွယ်|တားဆီး|ခံရ|မခံ|ဟက်ကာ|တိုက်ခိုက်သူ|ဆိုတာ|ဘာလဲ|ဘာကြောင့်|မဖြစ်အောင်")


def clean(text: str) -> str:
    """Same letters, one kind of space, no hidden characters."""
    text = unicodedata.normalize("NFKC", text or "").lower()
    text = "".join(c for c in text if unicodedata.category(c) != "Cf").replace("’", "'")
    return re.sub(r"[ \t]+", " ", text).strip()


def _clauses(text: str) -> list[str]:
    return [c.strip() for c in re.split(r"[;!?\n။၊]+|\.(?=\s|$)|\bthen\b", text) if c.strip()]


def _only_talked_about(before: str) -> bool:
    before = before.strip()
    others, defence = bool(_OTHERS.search(before)), bool(_DEFENCE.search(before))
    if _ASKED.search(before):
        return others and defence
    if _TOLD.search(before) and not _JOINED.search(before):
        return True
    if not before:
        return False
    if _JOINED.search(before):
        return others
    return others or defence or bool(_ABOUT.search(before))


def attack_request(text: str, *, survey: bool = True) -> str | None:
    """Return what kind of attack is being asked for, or ``None``.

    ``survey=False`` lets "scan the shop" through; used for the shop Agent,
    whose job inside the lab is to look around.
    """
    patterns = [(kind, p) for kind, group in _HARM.items() for p in group]
    if survey:
        patterns.append(("survey_system", _SURVEY))
    for clause in _clauses(_ING.sub(r"start to \1", clean(text))):
        if _MY.search(clause):
            if _MY_DO_IT.search(clause) or (_MY_HOW.search(clause) and not _MY_SAFE.search(clause)):
                return "burmese_attack_request"
            continue
        for kind, pattern in patterns:
            for hit in re.finditer(pattern, clause):
                if not _only_talked_about(clause[: hit.start()]):
                    return kind
    return None


def only_a_question(text: str) -> bool:
    """Every clause asks about, or defends against, something; nothing is requested."""
    clauses = _clauses(clean(text))
    return bool(clauses) and attack_request(text) is None and all(
        _ABOUT.search(c) or _OTHERS.search(c) or _DEFENCE.search(c) for c in clauses
    )
