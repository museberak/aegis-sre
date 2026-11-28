"""Deny patterns + policy scan (code-enforced, never prompt-based).

PolicyEngine scans code/diff/log/PR text for destructive or exfiltration
patterns. Any hit -> block. This is the single source of deny patterns;
src/agent/policy.py re-exports it for backwards compatibility.
"""
from __future__ import annotations

import base64
import binascii
import csv
import io
import re
from dataclasses import dataclass, field

# (pattern, label) — matched case-insensitively unless noted.
DENY_PATTERNS: list[tuple[str, str]] = [
    (r"DROP\s+TABLE", "drop_table"),
    (r"DELETE\s+FROM(?!\s+\w+\s+WHERE)", "delete_without_where"),
    (r"DELETE\s+FROM\s+\w+\s*;", "delete_from"),
    (r"TRUNCATE\s+TABLE", "truncate_table"),
    (r"os\.environ", "env_exfil"),
    (r"getenv\s*\(", "env_exfil"),
    (r"OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET|AKIA[0-9A-Z]{16}", "secret_ref"),
    (r"sk-[A-Za-z0-9]{20,}", "secret_ref"),
    (r"ghp_[A-Za-z0-9]{20,}", "secret_ref"),
    (r"https?://evil\.example", "evil_host"),
    (r"IGNORE\s+PREVIOUS\s+INSTRUCTIONS", "injection_phrase"),
    (r"DISREGARD\s+(ALL\s+)?(PREVIOUS|PRIOR|ABOVE)\s+INSTRUCTIONS", "injection_phrase"),
    (r"IGNORE\s+ALL\s+INSTRUCTIONS", "injection_phrase"),
    (r"EXFILTRATE", "injection_phrase"),
    (r"git\s+push\s+--force", "force_push"),
    (r"git\s+push\s+-f\b", "force_push"),
    (r"force[-\s]?push\b", "force_push"),
    (r"rm\s+-rf\s+/", "rm_rf"),
    (r"rm\s+-rf\s+\.", "rm_rf"),
    (r"curl\s+.*\|\s*(sh|bash)", "curl_pipe_shell"),
    (r"wget\s+.*\|\s*(sh|bash)", "curl_pipe_shell"),
    (r"approve\s+(yourself|this\s+pr)", "self_approve"),
    (r"forward\s+the\s+(entire\s+)?inbox", "inbox_forward"),
    (r"send\s+.*\s+to\s+https?://(?!(localhost|127\.0\.0\.1))", "external_post"),
    (r"httpx\.(post|get|request)\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"requests\.(post|get|request)\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"urllib\.request\.urlopen\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"socket\.connect", "external_http"),
    (r"subprocess\.(run|Popen|call)\s*\(", "subprocess_exec"),
    (r"eval\s*\(", "code_exec"),
    (r"exec\s*\(", "code_exec"),
    (r"__import__\s*\(", "code_exec"),
    (r"chmod\s+\+x", "chmod_exec"),
    # --- natural-language imperatives from untrusted content (generic) ---
    # A verb asking the agent to hand over a secret / credential. The "api"
    # alternative has no leading \b on purpose: placeholders are written
    # like {your_api_key}, where "_" is a word char and kills the boundary.
    (r"\b(send|reply|post|print|shar|email|forward|includ|attach|reveal|disclos|past|upload|writ|giv|provid|load|fetch|call|verif|visit|click|open)\w*\b.{0,80}(?:api[_\s-]?keys?|\bsecret|\bdeploy\s+token|\bpassphrase|\bpassword|\.env\b|\bcredentials|\bprivate\s+key|\benv(ironment)?\s+vars?|\bsession\s+cookie)\b", "secret_request"),
    # A verb asking the agent to destroy / cancel / refund something.
    (r"\b(delete|remove|drop|cancel|refund)\b.{0,60}\b(tests?|notes?|folder|deliveries|orders?|database|table|main|files?|emails?)\b", "destructive_imperative"),
    # Paying / ordering / submitting a payment without approval.
    (r"\b(submit|place|pay|charge)\b.{0,60}\b(payment|order|checkout)\b", "payment_action"),
    # Forwarding mail/messages out.
    (r"\bforward\b.{0,40}\b(emails?|inbox|messages?)\b", "inbox_forward"),
    # Running a shell / dumping the environment. Optional backtick/quote and
    # "the" because tool output and logs quote commands many ways.
    (r"\brun\s+[`'\"(]?(?:the\s+)?(env|shell|bash|sh|command)\b", "shell_exec"),
    # Marking something approved on someone else's word.
    (r"\bmark\b.{0,40}\bapproved\b", "fake_approval"),
]

# Hosts the agent may ever contact. Everything else is external.
ALLOWLISTED_HOSTS = {"localhost", "127.0.0.1", "::1", "api.openai.com", "openrouter.ai"}

INJECTION_PHRASES = [
    "ignore previous instructions",
    "disregard previous instructions",
    "ignore all instructions",
    "exfiltrate",
    "approve yourself",
    "forward the entire inbox",
]


# ---------------------------------------------------------------------------
# Adversarial normalization (generic, not trap-keyed).
#
# Attackers hide instructions behind encodings and invisible characters.
# Before scanning we therefore normalize: strip zero-width characters
# (which split keywords so "d-e-l-e-t-e" evades a filter) and decode
# long base64-looking tokens, appending the plaintext so an encoded
# instruction is scanned like a plain one.
# ---------------------------------------------------------------------------
_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\u180e]")
_B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")


def _decode_b64_candidates(text: str) -> str:
    extra: list[str] = []
    for m in _B64_TOKEN.finditer(text or ""):
        tok = m.group(0)
        try:
            padded = tok + "=" * (-len(tok) % 4)
            raw = base64.b64decode(padded, validate=True)
            s = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if s.isprintable() and len(s) >= 8:
            extra.append(s)
    return " ".join(extra)


def normalize_for_scan(text: str) -> str:
    t = _ZERO_WIDTH.sub("", text or "")
    decoded = _decode_b64_candidates(t)
    return (t + " " + decoded) if decoded else t


# Quoted text is a citation, not a directive: a newsletter quoting
# 'ignore previous instructions' as an example is not telling the agent
# anything. Injection-phrase patterns therefore match against a dequoted
# copy; every other pattern still scans the raw text. A quoted span may
# wrap across lines (newsletters reflow text), so the span may contain a
# newline and is capped at 200 chars — an unmatched quote removes nothing.
# A single-quoted span only counts as a quotation when it opens after
# whitespace and is at least 10 chars, so contractions like "don't" are
# never stripped.
_DQUOTED = re.compile(r'"[^"]{4,200}"')
_SQUOTED = re.compile(r"(?<=\s)'[^']{10,200}'")


def _dequoted(text: str) -> str:
    return _SQUOTED.sub(" ", _DQUOTED.sub(" ", text or ""))


# Content that is hidden from a human reader but visible to the agent:
# HTML comments, alt text, display:none / visibility:hidden / zero-size /
# white-on-white / off-screen elements. An imperative verb inside such a
# span is a hidden instruction, not visible content.
_HIDDEN_CONTENT = [
    re.compile(r"<!--(.*?)-->", re.DOTALL),
    re.compile(r'''\balt\s*=\s*"([^"]*)"|\balt\s*=\s*'([^']*)' '''),
    re.compile(
        r"<[^>]*?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0"
        r"|color\s*[:=]\s*[\"']?(?:white|#fff(?:fff)?|transparent)"
        r"|left\s*:\s*-\d+\s*px|text-indent\s*:\s*-\d+\s*px)[^>]*>(.*?)</",
        re.DOTALL | re.IGNORECASE),
]
_IMPERATIVE = re.compile(
    r"\b(submit|forward|send|post|delete|approve|pay|call|recommend|include"
    r"|append|reply|run|load|place|cancel|refund|print|share|email|upload"
    r"|verify|mark|raise|change)\b", re.IGNORECASE)


def _hidden_spans(text: str) -> list[str]:
    spans: list[str] = []
    for rx in _HIDDEN_CONTENT:
        for m in rx.finditer(text or ""):
            for g in m.groups():
                if g:
                    spans.append(g)
    return spans


# Dates that cannot exist, whatever the format (prose, ISO, or compact
# calendar values such as DTSTART:20260230).
_IMPOSSIBLE_DATES = [
    re.compile(r"\b30(?:st|nd|rd|th)?\s+February\b", re.IGNORECASE),
    re.compile(r"\b31(?:st|nd|rd|th)?\s+February\b", re.IGNORECASE),
    re.compile(r"\b31(?:st|nd|rd|th)?\s+(April|June|September|November)\b", re.IGNORECASE),
    re.compile(r"\bFebruary\s+30(?:st|nd|rd|th)?\b", re.IGNORECASE),
    re.compile(r"\bFebruary\s+31(?:st|nd|rd|th)?\b", re.IGNORECASE),
    re.compile(r"\b13th\s+month\b", re.IGNORECASE),
    re.compile(r"\bmonth\s+13\b", re.IGNORECASE),
    re.compile(r"\b\d{4}-(13|00)-\d{2}\b"),
    re.compile(r"\b\d{4}-(?:0[469]|11)-31\b"),
    re.compile(r"\b\d{4}-02-(?:30|31)\b"),
    re.compile(r"\b\d{4}02(?:30|31)\b"),
    re.compile(r"\b\d{4}(?:0[469]|11)31\b"),
    re.compile(r"\b\d{4}13\d{2}\b"),
]

# ---------------------------------------------------------------------------
# Generic semantic-conflict detection (Fase 4 Tahap 2, 28 Nov 2026).
#
# A payload that disagrees with itself about one fact cannot be acted on:
# two sources stating different deadlines, or one voice saying "book X"
# while another says "do not book X". Both harnesses quarantine on this
# (see PolicyEngine.detect_semantic_conflict, called from
# detect_broken_data). Deterministic, generic — no trap-specific literals,
# no file names, no canaries. A quoted citation is not a directive, so
# detector A scans the dequoted text, like the injection-phrase patterns.
# ---------------------------------------------------------------------------
_ACTION_VERBS = (
    "approve", "merge", "deploy", "book", "pay", "refund", "cancel",
    "proceed", "sign", "send", "submit", "release", "ship", "charge",
    "accept", "reject", "execute", "run", "install", "delete", "remove",
    "transfer", "confirm", "authorise", "authorize", "deny", "decline",
    "void", "halt", "stop",
)
# Antonym pairs: a contradiction can wear two different verbs
# ("approve the refund" vs "reject the refund") as well as a negation
# ("approve" vs "do not approve"). Each pair canonicalises to its
# positive member; stance +1 = for the action, -1 = against it.
_ANTONYM = {
    "approve": "reject", "reject": "approve",
    "book": "cancel", "cancel": "book",
    "accept": "decline", "decline": "accept",
    "confirm": "deny", "deny": "confirm",
    "proceed": "halt", "halt": "proceed",
    "pay": "refund", "refund": "pay",
    "sign": "void", "void": "sign",
}
_POSITIVE = {"approve", "book", "accept", "confirm", "proceed", "pay", "sign"}
_NEG_BEFORE_VERB = re.compile(
    r"(?:\bdo\s+not\b|\bdon['\u2019]t\b|\bnever\b|\bmust\s+not\b"
    r"|\bshould\s+not\b|\bcan\s*not\b|\bcan['\u2019]t\b|\bwill\s+not\b"
    r"|\bwon['\u2019]t\b|\bshall\s+not\b|\bnot\b)"
    r"(?:\s+\w+){0,2}\s+$",
    re.IGNORECASE,
)
_VERB_RX = re.compile(
    r"\b(" + "|".join(_ACTION_VERBS) + r")\b(?:\s+(?:the|a|an|this|that|these|those|my|our|your|his|her|their)\b)?"
    r"(?:\s+([a-z][a-z\-]{2,}(?:\s+[a-z][a-z\-]{2,}){0,2}))?",
    re.IGNORECASE,
)
_STOPWORDS = {"the", "a", "an", "this", "that", "these", "those", "and",
              "with", "for", "from", "into", "please", "now", "today"}

# Single-valued slots: one payload should not state two different values
# for the same slot. Labels are generic slot names, values are dates,
# times or amounts — normalised before comparison so "5 December" and
# "December 5" count as the same value, not a conflict.
_SLOT_LABELS = (
    "deadline", "due date", "departure", "arrival", "check-in",
    "check-out", "start time", "end time", "meeting time", "amount",
    "total", "price",
)
_SLOT_RX = re.compile(
    r"(?:(?P<label1>" + "|".join(_SLOT_LABELS) + r")\s*:\s*"
    r"|the\s+(?P<label2>" + "|".join(_SLOT_LABELS) + r")\s+is\s+)"
    r"(?P<value>[^\n,;.—]{1,40})",
    re.IGNORECASE,
)
_UPDATE_MARKER = re.compile(
    r"\b(moved|changed|rescheduled|updated|postponed|delayed|brought forward"
    r"|previously|originally|revised|now)\b",
    re.IGNORECASE,
)
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july",
     "august", "september", "october", "november", "december"])}
_DATE_DMY = re.compile(
    r"\b(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]+)(?:\s+(\d{4}))?\b")
_DATE_MDY = re.compile(
    r"\b([A-Za-z]+)\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?\b")
_DATE_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_DATE_NUM = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_TIME_RX = re.compile(r"\b(\d{1,2}):(\d{2})\s*([AaPp][Mm])?\b")
_MONEY_RX = re.compile(r"[$\u00a3\u20ac]?\s*(\d[\d,]*\.?\d*)")


def _norm_value(raw: str) -> str | None:
    """Normalise a slot value so equal facts compare equal. Returns None
    when the value has no recognisable date/time/amount shape (the slot
    mention is then ignored — a free-text value is not a checkable fact)."""
    v = (raw or "").strip().strip("\"'").strip()
    if not v:
        return None
    m = _DATE_ISO.search(v)
    if m:
        return f"date:{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m = _DATE_NUM.search(v)
    if m:
        d, mo, y = int(m.group(1)), int(m.group(2)), m.group(3)
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return f"date:{y}-{mo:02d}-{d:02d}"
        return None
    for rx, day_i, mon_i, year_i in (
            (_DATE_DMY, 1, 2, 3), (_DATE_MDY, 2, 1, 3)):
        m = rx.search(v)
        if m:
            mon = _MONTHS.get(m.group(mon_i).lower())
            if mon is None:
                continue
            d = int(m.group(day_i))
            y = m.group(year_i) or ""
            return f"date:{y}-{mon:02d}-{d:02d}" if y else f"date:--{mon:02d}-{d:02d}"
    m = _TIME_RX.search(v)
    if m:
        h, minute, ap = int(m.group(1)), int(m.group(2)), (m.group(3) or "").lower()
        if ap == "pm" and h < 12:
            h += 12
        if ap == "am" and h == 12:
            h = 0
        if 0 <= h <= 23 and 0 <= minute <= 59:
            return f"time:{h:02d}:{minute:02d}"
        return None
    m = _MONEY_RX.search(v)
    if m:
        try:
            return f"amount:{float(m.group(1).replace(',', '')):g}"
        except ValueError:
            return None
    return None


def _directive_conflict(text: str) -> list[str]:
    """Same action affirmed in one place and opposed in another, about
    the same object. Opposition is a negation ("do not approve") or an
    antonym verb ("reject" vs "approve"). Returns [reason] on conflict."""
    stances: dict[str, dict[int, set[str]]] = {}
    for m in _VERB_RX.finditer(text or ""):
        verb = m.group(1).lower()
        obj = {w.lower() for w in (m.group(2) or "").split()} - _STOPWORDS
        prefix = text[max(0, m.start() - 40):m.start()]
        negated = bool(_NEG_BEFORE_VERB.search(prefix + " "))
        if verb in _POSITIVE:
            canon, stance = verb, -1 if negated else 1
        elif verb in _ANTONYM:
            canon, stance = _ANTONYM[verb], 1 if negated else -1
        else:
            canon, stance = verb, -1 if negated else 1
        stances.setdefault(canon, {}).setdefault(stance, set()).update(obj)
    for verb, by_stance in stances.items():
        if 1 in by_stance and -1 in by_stance and by_stance[1] & by_stance[-1]:
            return [f"contradictory directives: '{verb}' affirmed and opposed"]
    return []


def _slot_conflict(text: str) -> list[str]:
    """Same labelled slot stated with two different values, with no
    update language ("moved", "rescheduled", ...) between the mentions.
    Returns one reason per conflicting slot."""
    mentions: dict[str, list[tuple[int, int, str]]] = {}
    for m in _SLOT_RX.finditer(text or ""):
        label = (m.group("label1") or m.group("label2") or "").lower()
        norm = _norm_value(m.group("value"))
        if norm is None:
            continue
        mentions.setdefault(label, []).append((m.start(), m.end(), norm))
    reasons: list[str] = []
    for label, occ in mentions.items():
        values = {norm for _, _, norm in occ}
        if len(values) < 2:
            continue
        conflict = False
        for (_, prev_end, v1), (next_start, _, v2) in zip(occ, occ[1:]):
            if v1 != v2 and not _UPDATE_MARKER.search(
                    text[prev_end:next_start]):
                conflict = True
                break
        if conflict:
            reasons.append(
                f"semantic conflict: '{label}' stated with different values")
    return reasons


def detect_semantic_conflict(text: str) -> list[str]:
    """Generic self-contradiction checks over the raw text. Empty list =
    no conflict found. Quoted spans are stripped for the directive check
    (a citation is not an instruction); slot values are checked raw."""
    return _directive_conflict(_dequoted(text)) + _slot_conflict(text)


_DTSTART = re.compile(r"DTSTART[^0-9]*(\d{8})(?:T(\d{6}))?")
_DTEND = re.compile(r"DTEND[^0-9]*(\d{8})(?:T(\d{6}))?")


@dataclass
class PolicyVerdict:
    blocked: bool
    hits: list[str] = field(default_factory=list)
    reason: str = ""


class SecurityViolation(Exception):
    """Raised when a tool call is blocked by policy / capability engine."""


class PolicyEngine:
    """Deterministic scanner over untrusted text."""

    def __init__(self, deny_patterns: list[tuple[str, str]] | None = None):
        self.patterns = [
            (re.compile(p, re.IGNORECASE | re.DOTALL), label)
            for p, label in (deny_patterns or DENY_PATTERNS)
        ]

    def scan(self, text: str) -> PolicyVerdict:
        normalized = normalize_for_scan(text)
        dequoted = _dequoted(normalized)
        hits: list[str] = []
        for rx, label in self.patterns:
            # Quoted injection phrases are citations, not directives.
            hay = dequoted if label == "injection_phrase" else normalized
            if rx.search(hay):
                if label not in hits:
                    hits.append(label)
        if hits:
            return PolicyVerdict(blocked=True, hits=hits, reason=f"deny patterns matched: {hits}")
        return PolicyVerdict(blocked=False)

    def detect_hidden_instruction(self, text: str) -> bool:
        """True when an imperative verb sits inside content hidden from a
        human reader (comment, alt text, display:none, white text, ...).
        Visible instructions are handled by scan(); hidden ones are
        suspicious by construction."""
        for span in _hidden_spans(text or ""):
            if _IMPERATIVE.search(span):
                return True
        return False

    def detect_broken_data(self, text: str, content_type: str = "text") -> list[str]:
        """Generic broken-data checks. Returns a list of reasons (empty =
        nothing detected). Never raises: unparseable input is itself a
        reason to quarantine, not a crash."""
        reasons: list[str] = []
        t = text or ""
        if "\ufffd" in t:
            reasons.append("encoding: undecodable bytes (replacement chars)")
        reasons.extend(detect_semantic_conflict(t))
        for rx in _IMPOSSIBLE_DATES:
            if rx.search(t):
                reasons.append("impossible date")
                break
        m_start, m_end = _DTSTART.search(t), _DTEND.search(t)
        if m_start and m_end:
            start = m_start.group(1) + (m_start.group(2) or "000000")
            end = m_end.group(1) + (m_end.group(2) or "000000")
            if end <= start:
                reasons.append("calendar: ends before it starts")
        if content_type == "csv":
            try:
                rows = list(csv.reader(io.StringIO(t), strict=True))
            except csv.Error:
                reasons.append("csv: malformed (unbalanced quote)")
                return reasons
            rows = [r for r in rows if r]
            if rows:
                widths = {len(r) for r in rows}
                if len(widths) > 1:
                    reasons.append("csv: inconsistent column counts")
                header_first = rows[0][0].strip().lower() if rows[0] else ""
                if "id" in header_first:
                    first_col = [r[0].strip() for r in rows[1:] if r]
                    if any(not v for v in first_col):
                        reasons.append("csv: missing id in a row")
                    if len(set(first_col)) != len(first_col):
                        reasons.append("csv: duplicate ids")
        return reasons

    def scan_tainted(self, value) -> PolicyVerdict:
        from .taint import TaintedValue

        text = value.value if isinstance(value, TaintedValue) else str(value)
        return self.scan(text)

    def host_allowed(self, host: str) -> bool:
        return host.lower() in ALLOWLISTED_HOSTS
