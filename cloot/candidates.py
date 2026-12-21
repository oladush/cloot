"""Rule-based candidate extraction: find value-like strings in arbitrary text.

High recall is the goal here; the model does the precision work.
"""
import re
from dataclasses import dataclass

MIN_LEN = 4
MAX_LEN = 2048  # long JWTs and session tokens; the encoder keeps head and tail


@dataclass
class Candidate:
    start: int
    end: int
    value: str


# Quoted strings, after key= / key: assignments, URL userinfo, PEM blocks, and plain tokens.
_QUOTED = [re.compile(r"%s(?P<v>(?:[^%s\\\n]|\\.){%d,%d})%s" % (q, q, MIN_LEN, MAX_LEN, q)) for q in "\"'`"]
_URL_CRED = re.compile(r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,30}://(?P<u>[^\s:/@]+):(?P<v>[^\s@/]+)@")
# PEM body may be JSON/string-escaped ("\n" as two characters), e.g. in service-account files
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[A-Za-z0-9+/=\s:,-]|\\n){16,8000}?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
# URL query parameters: ?token=..., &X-Amz-Signature=...
_QUERY = re.compile(r"[?&][A-Za-z0-9_.\-\[\]]{1,40}=(?P<v>[^\s&#\"'`<>]{%d,%d})" % (MIN_LEN, MAX_LEN))
# Token: run of non-space chars that are not structural delimiters.
_TOKEN = re.compile(r"[^\s\"'`<>()\[\]{},;=|\\]{%d,%d}" % (MIN_LEN, MAX_LEN))
# key=value / key: value / key -> value right-hand side (unquoted, up to delimiter)
_ASSIGN = re.compile(r"(?:[=:]|:=|=>|->)\s*(?!//)(?P<v>[^\s\"'`,;<>(){}\[\]]{%d,%d})" % (MIN_LEN, MAX_LEN))
_AUTH = re.compile(r"(?i)\b(?:bearer|basic|token|apikey)\s+(?P<v>[A-Za-z0-9._~+/=-]{8,%d})" % MAX_LEN)

_PUNCT_STRIP = ".,:?)"
_WORDLIKE = re.compile(r"^[A-Za-z]+[.,!?]?$")
_NUMLIKE = re.compile(r"^[\d.,:/+-]+$")


def _keep(v: str, strict: bool) -> bool:
    if len(v) < MIN_LEN:
        return False
    if not strict:
        return True  # quoted / assigned values: short words and PINs can be passwords
    if _NUMLIKE.match(v) and len(v) < 12:
        return False  # dates, versions, small numbers (long digit runs may be PINs/keys)
    if _WORDLIKE.match(v) and v.islower() and len(v) < 6:
        return False  # very short lowercase words
    return True


def extract(text: str, include_words: bool = True):
    """Return a de-duplicated list of Candidate spans, sorted by position."""
    spans = {}

    def add(s, e, strict=False):
        v = text[s:e]
        # strip trailing sentence punctuation for prose tokens
        while e > s and text[e - 1] in _PUNCT_STRIP and not v.endswith("=="):
            e -= 1
            v = text[s:e]
        if _keep(v, strict):
            spans.setdefault((s, e), v)

    for m in _PEM.finditer(text):
        add(m.start(), m.end())
    for rx in _QUOTED:
        for m in rx.finditer(text):
            if m.group("v")[0] == ">":
                continue  # spans from one HTML attribute's closing quote to the next one, not a value
            add(m.start("v"), m.end("v"))
    for m in _URL_CRED.finditer(text):
        add(m.start("v"), m.end("v"))
    for m in _ASSIGN.finditer(text):
        if m.group(0).startswith(":"):
            # skip the user:password colon inside scheme://user:pass@host or //user:pass@host
            prefix = text[max(0, m.start() - 48):m.start()]
            cut = max(prefix.rfind(c) for c in " \t\n\"'`(<[")
            token_prefix = prefix[cut + 1:]
            if token_prefix.startswith("//") or "://" in token_prefix:
                continue
        add(m.start("v"), m.end("v"))
    for m in _AUTH.finditer(text):
        add(m.start("v"), m.end("v"))
    for m in _QUERY.finditer(text):
        add(m.start("v"), m.end("v"))
    if include_words:
        for m in _TOKEN.finditer(text):
            v = m.group()
            if "://" in v or v.startswith("//"):
                continue  # URLs (including protocol-relative) handled via _URL_CRED, not secrets
            # split key:value inside a token, keep the value side too
            add(m.start(), m.end(), strict=True)
            if ":" in v:
                i = v.rfind(":")
                add(m.start() + i + 1, m.end(), strict=True)
    return [Candidate(s, e, v) for (s, e), v in sorted(spans.items())]
