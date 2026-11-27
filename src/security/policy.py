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
