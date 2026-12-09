"""Scan pipeline: walk files, score with the CNN, enrich with the LLM, dedup findings."""
import bisect
import os
import re
from dataclasses import dataclass, asdict

from .llm import fix_destination, fix_username

# scheme://user:password@host — parsed in code because LLMs reliably mangle the split
# (passwords themselves may contain '@', so the delimiter is the LAST '@' before the host)
_URL_CRED = re.compile(r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,30}://"
                       r"(?P<u>[^\s:/@\"'`<>]*):(?P<v>[^\s\"'`<>/]+)@(?P<h>[^\s\"'`<>]+)")

# ssh/scp/sftp logins without a password in the text (key-based auth): user@host in a command line
_SSH_CRED = re.compile(r"\b(?:ssh|scp|sftp|rsync)\b[^\n|;&]*?\s(?P<u>[a-z_][a-z0-9_.-]{1,31})"
                       r"@(?P<h>[a-z0-9][a-z0-9.-]+\.[a-z]{2,})")

# ~/.pgpass lines: host:port:database:username:password (leading '#' lines are comments)
_PGPASS = re.compile(r"(?m)^(?P<h>[^\s:#][^:\s]*):(?P<port>\d{2,5}):(?P<db>[^:\s]+):"
                     r"(?P<u>[^:\s]+):(?P<v>\S+)$")

# a password keyword near a candidate: the CNN sees only ~64 bytes of left context, so a
# secret mentioned a line away from the word "пароль" scores ~0 — gate its window anyway
_KEYWORD = re.compile(r"(?i)(парол|passw|passwd|\bpwd\b|passphrase|пассворд|учётк|учетк|секрет|secret)")

# hosts/IPs (optionally with a port) — for the "exactly one address in the fragment" fallback
_HOST_TOKEN = re.compile(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+)"
                         r"(?::\d{1,5})?\b", re.I)

_TOKEN_CONT = re.compile(r"[^\s\"'`,;<>(){}\[\]]")
_HOSTLIKE = re.compile(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", re.I)
_OVPN_REMOTE = re.compile(r"(?m)^\s*remote\s+(?P<h>\S+)")
_PLACEHOLDER = re.compile(r"(?i)(password|passwd|pass|pwd|user(name)?|login|secret|token|changeme|x+|"
                          r"<[^>]*>|\$\{[^}]*\})")


def _clean_username(username, secret):
    """The model sometimes puts the host or the password itself into "username"; drop those."""
    if not username:
        return None
    if "@" not in username and _HOSTLIKE.fullmatch(username):
        return None
    if secret and username.rstrip("!.?") == secret.rstrip("!.?"):
        return None
    return username

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".cache",
             "models", "bonsai-8b", "onnx"}
MAX_BYTES = 2_000_000
# dependency lock files hold only checksums and translation catalogs only prose
SKIP_FILES = {"go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
              "Cargo.lock", "composer.lock", "Gemfile.lock", "uv.lock"}
SKIP_EXT = {".po", ".pot", ".mo", ".gguf", ".onnx", ".pt", ".safetensors", ".bin"}

CHUNK_CHARS = 6000
CHUNK_OVERLAP = 400
GATE_WIN = 600  # chars of context around a CNN hit sent to the LLM in gated mode


@dataclass
class Finding:
    file: str
    line: int
    secret: str
    kind: str
    score: float
    source: str                      # "cnn+llm" | "llm" | "cnn"
    username: str | None = None
    destination: str | None = None
    description: str | None = None

    def to_dict(self, mask_secret=True):
        d = asdict(self)
        if mask_secret:
            d["secret"] = mask(d["secret"])
        return d


def mask(v):
    if v is None:
        return "-"
    return v[:3] + "*" * max(0, min(len(v) - 5, 12)) + v[-2:] if len(v) > 6 else "*" * len(v)


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for f in sorted(files):
                    if f not in SKIP_FILES and os.path.splitext(f)[1] not in SKIP_EXT:
                        yield os.path.join(root, f)
        else:
            yield p


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        raw = open(path, "rb").read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None  # binary
    return raw.decode("utf-8", "replace")


def chunk_text(text, size=CHUNK_CHARS, overlap=CHUNK_OVERLAP):
    """Split on line boundaries; every chunk knows its offset in the original text."""
    if len(text) <= size:
        return [(0, text)]
    chunks, start = [], 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            nl = text.rfind("\n", start + size // 2, end)
            if nl > start:
                end = nl + 1
        chunks.append((start, text[start:end]))
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return chunks


def _line_of(line_starts, pos):
    return bisect.bisect_right(line_starts, pos)


def _extend(text, start, end):
    """Grow a span to the end of its whitespace-delimited token (see the trailing-'!' problem)."""
    while end < len(text) and _TOKEN_CONT.match(text[end]):
        end += 1
    return text[start:end]


def _gate_windows(text, hits, covered):
    """Windows around CNN hits (merged, snapped to line boundaries) — the fragments the LLM
    actually needs to read. Hits already parsed deterministically don't gate anything."""
    spans = []
    for h in hits:
        if covered(h["start"], h["end"]):
            continue
        spans.append([max(0, h["start"] - GATE_WIN), min(len(text), h["end"] + GATE_WIN)])
    spans.sort()
    merged = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out = []
    for s, e in merged:
        nl = text.rfind("\n", 0, s)
        s = nl + 1 if nl >= 0 else s
        nl = text.find("\n", e)
        out.append((s, nl if nl >= 0 else e))
    return out


class Scanner:
    def __init__(self, detector, analyzer=None, llm_min_cnn=0.05, llm_sweep=False, keep_cnn=False):
        """The CNN is the prefilter: it finds leaked-secret candidates, the LLM only reads the
        context around them. llm_min_cnn: CNN score at which a hit gates its context window
        into the LLM. llm_sweep: send every chunk to the LLM instead (slow, recall-first).
        keep_cnn: also report CNN hits the LLM did not confirm (source "cnn")."""
        self.det = detector
        self.analyzer = analyzer
        self.llm_min_cnn = llm_min_cnn
        self.llm_sweep = llm_sweep
        self.keep_cnn = keep_cnn

    def iter_paths(self, paths, progress=None):
        """Yield (path, findings) file by file, so callers can stream results."""
        for path in iter_files(paths):
            text = read_text(path)
            if not text or not text.strip():
                continue
            if progress:
                progress(path)
            yield path, self.scan_text(text, path)

    def scan_paths(self, paths, progress=None):
        findings = []
        for _, fs in self.iter_paths(paths, progress):
            findings.extend(fs)
        return findings

    def scan_text(self, text, path="<text>"):
        line_starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
        # with an LLM attached, scan deep below the gate: weak hits near a password keyword
        # still open a window (the CNN's ~64-byte context misses distant keywords)
        hits = self.det.scan(text, threshold=1e-5 if self.analyzer else None)
        if self.analyzer is None:
            return [Finding(path, _line_of(line_starts, h["start"]), h["value"], h["type"],
                            round(h["score"], 3), "cnn") for h in hits]
        strong = [h for h in hits if h["score"] >= self.llm_min_cnn]
        weak = [h for h in hits if h["score"] < self.llm_min_cnn
                and _KEYWORD.search(text[max(0, h["start"] - 250):h["end"] + 100])]

        out = []

        def _addr_like(d):
            """A concrete address (host/IP/URL), as opposed to a port, label or base64 blob."""
            return bool(d) and " " not in d and \
                (bool(_HOSTLIKE.search(d)) or bool(re.search(r"\d{1,3}(?:\.\d{1,3}){3}", d)))

        def add(f):
            """Merge with an existing finding for the same secret when the usernames and destinations
            are compatible (equal, one null, or one contains the other); keep the more specific.
            Overlapping windows make the model re-report one credential with a drifting
            destination: same secret + same login + a non-address destination is a duplicate,
            while two concrete addresses (primary/backup hosts) stay separate findings."""
            for g in out:
                if g.secret != f.secret:
                    continue
                same_user = g.username and f.username and \
                    (g.username == f.username or g.username.startswith(f.username)
                     or f.username.startswith(g.username))
                if g.username and f.username and not same_user:
                    continue
                d1, d2 = g.destination, f.destination
                compatible = d1 is None or d2 is None or d1 == d2 or d1 in d2 or d2 in d1
                if not compatible and not (same_user and not (_addr_like(d1) and _addr_like(d2))):
                    continue
                if f.username and len(f.username) > len(g.username or ""):
                    g.username = f.username
                if d2 and (d1 is None or (len(d2) > len(d1) and
                                          (_addr_like(d2) or not _addr_like(d1)))):
                    g.destination = d2
                g.score = max(g.score, f.score)
                return
            out.append(f)

        # connection strings are parsed deterministically: user, password and host split exactly
        url_spans = []
        for m in _URL_CRED.finditer(text):
            url_spans.append((m.start(), m.end()))
            secret = m.group("v").rstrip(".,;)")
            if _PLACEHOLDER.fullmatch(secret):
                continue  # documentation patterns like scheme://user:password@host
            add(Finding(path, _line_of(line_starts, m.start("v")), secret, "password",
                        round(self.det.classify([secret])[0]["score"], 3), "url",
                        m.group("u") or None, m.group(0),
                        "credential in connection string"))

        def covered(pos, end):
            return any(pos < e and end > s for s, e in url_spans)

        for m in _SSH_CRED.finditer(text):
            if not covered(m.start("u"), m.end("h")):
                add(Finding(path, _line_of(line_starts, m.start("u")), None, "login",
                            0.0, "ssh", m.group("u"), m.group("h"),
                            "login without password (key-based auth?)"))

        # .pgpass-style lines: host:port:database:user:password, split exactly in code
        for m in _PGPASS.finditer(text):
            url_spans.append((m.start(), m.end()))
            secret = m.group("v")
            if _PLACEHOLDER.fullmatch(secret):
                continue
            add(Finding(path, _line_of(line_starts, m.start("v")), secret, "password",
                        round(self.det.classify([secret])[0]["score"], 3), "pgpass",
                        m.group("u"), m.group("h"),
                        f"pgpass entry, database {m.group('db')}"))

        windows = ([(off, off + len(frag)) for off, frag in chunk_text(text)] if self.llm_sweep
                   else _gate_windows(text, strong + weak, covered))
        for wstart, wend in windows:
            frag = text[wstart:wend]
            frag_hits = [h for h in strong if wstart <= h["start"] < wend]
            entries = self.analyzer.analyze(frag, [h["value"] for h in frag_hits])
            by_value = {h["value"]: h for h in hits}

            def cnn_score(value, pos):
                if value in by_value:
                    return by_value[value]["score"], "cnn+llm"
                v = self.det.classify([value], context=text[max(0, pos - 64):pos])[0]
                return v["score"], "llm"

            for e in entries:
                secret = e["secret"]
                anchor = secret or e["username"]
                pos = text.find(anchor, wstart, wend) if anchor else -1
                if pos < 0 and anchor:
                    pos = text.find(anchor)
                if pos < 0:
                    continue  # hallucinated value, not in the file
                if secret and covered(pos, pos + len(secret)):
                    continue  # already reported by the URL parser
                username = _clean_username(fix_username(e["username"], frag), secret)
                if username and username not in text:
                    username = None  # hallucinated login
                dest = e["destination"]
                if dest and (dest not in text or " " in dest):
                    dest = fix_destination(dest, frag)  # snap a retyped host, drop prose
                if dest and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", dest) and "://" not in dest:
                    dest = None  # an email address is a contact/username, never a destination
                if secret:
                    # a sentence-final '.' glued to the password in prose is not part of it
                    dot_trimmed = False
                    if secret.endswith(".") and len(secret) > 4 and \
                            (pos + len(secret) >= len(text) or text[pos + len(secret)] in " \t\n"):
                        secret = secret.rstrip(".")
                        dot_trimmed = True
                    # the model may drop a trailing '!' or '#' that belongs to the password:
                    # extend to the token boundary and let the CNN pick the more likely value,
                    # but never swallow sentence-final punctuation (a '.' before a space/newline)
                    ext = _extend(text, pos, pos + len(secret))
                    while ext and ext[-1] in ".,;" and \
                            (pos + len(ext) >= len(text) or text[pos + len(ext)] in " \t\n"):
                        ext = ext[:-1]
                    if ext != secret and not dot_trimmed and not covered(pos, pos + len(ext)):
                        if cnn_score(ext, pos)[0] >= cnn_score(secret, pos)[0]:
                            secret = ext
                    score, source = cnn_score(secret, pos)
                else:
                    score, source = 0.0, "llm"
                if dest is None and secret and username is None:
                    # anonymous secret (wifi, shared) and exactly one address in the
                    # fragment: it is what the secret unlocks. With a named account the
                    # model's explicit null wins — "same password as above" has no address.
                    hosts = {m.group(0) for m in _HOST_TOKEN.finditer(frag)}
                    if len(hosts) == 1:
                        dest = hosts.pop()
                add(Finding(path, _line_of(line_starts, pos), secret, e["kind"],
                            round(score, 3), source, username, dest, e["description"]))

        if self.keep_cnn:
            strong = [h for h in hits if h["score"] >= self.det.threshold]
            for h in strong:
                if covered(h["start"], h["end"]):
                    continue
                if any(f.secret == h["value"] for f in out):
                    continue
                add(Finding(path, _line_of(line_starts, h["start"]), h["value"], h["type"],
                            round(h["score"], 3), "cnn", None, None, "not confirmed by LLM"))

        # OpenVPN-style configs: every `remote HOST` line is a destination of the shared secret
        remotes = [m.group("h") for m in _OVPN_REMOTE.finditer(text)]
        if remotes:
            for f in [f for f in out if f.secret and f.username is None]:
                for h in remotes:
                    add(Finding(path, f.line, f.secret, f.kind, f.score, f.source,
                                None, h, f.description))
        return out
