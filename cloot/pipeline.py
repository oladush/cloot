"""Scan pipeline: walk files, score with the CNN, enrich with the LLM, dedup findings."""
import bisect
import os
import re
import time
from dataclasses import dataclass, asdict

from .artifacts import EvidenceStore, discover_inventory
from .kdbx import DEFAULT_MAX_ENTRIES, Attempt, KdfLimits, load_keyfile, open_kdbx
from .llm import fix_destination, fix_username

# scheme://user:password@host — parsed in code because LLMs reliably mangle the split
# (passwords themselves may contain '@', so the delimiter is the LAST '@' before the host)
_URL_CRED = re.compile(r"(?<![a-zA-Z0-9+.-])(?:jdbc:)?[a-zA-Z][a-zA-Z0-9+.-]{0,30}://"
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

# ADO.NET / key-value connection strings: Host=...;Username=...;Password=...;
_KV_VAL = r"(?:\"(?P<dq>[^\";]+)\"|'(?P<sq>[^';]+)'|(?P<v>[^;\s\"']+))"
_KV_CONN_HOST = re.compile(r"(?i)\b(?:host|server|data\s+source|address)\s*=\s*" + _KV_VAL)
_KV_CONN_USER = re.compile(r"(?i)\b(?:username|user\s*id|userid|uid)\s*=\s*" + _KV_VAL)
_KV_CONN_PASS = re.compile(r"(?i)\b(?:password|pwd)\s*=\s*" + _KV_VAL)

# CLI tools with inline credentials: mysql/mysqldump -h H -u U -pP, docker login H -u U -p P,
# mount //H/share -o username=U,password=P, curl -u U:P https://H/...
_MYSQL_CMD = re.compile(r"(?i)\b(?:mysql|mysqldump|mariadb)\b(?P<args>[^\n|&]*)")
_MYSQL_HOST = re.compile(r"(?:\s-h\s*|\s--host[=\s])(?P<h>[^\s\"']+)")
_MYSQL_USER = re.compile(r"(?:\s-u\s*|\s--user[=\s])(?P<u>[^\s\"']+)")
_MYSQL_PASS = re.compile(r"(?:\s-p\s*|\s--password[=\s])(?P<p>[^\s\"']+)")
_DOCKER_LOGIN = re.compile(r"(?i)\bdocker\s+login\b(?P<args>[^\n|&]*)")
_DOCKER_USER = re.compile(r"(?:\s-u\s+|\s--username[=\s])(?P<u>[^\s\"']+)")
_DOCKER_PASS = re.compile(r"(?:\s-p\s+|\s--password[=\s])(?P<p>[^\s\"']+)")
_MOUNT_CMD = re.compile(r"(?i)\bmount\b(?P<args>[^\n|&]*)")
_MOUNT_OPTS = re.compile(r"\s-o\s+(?:\"(?P<dq>[^\"]+)\"|'(?P<sq>[^']+)'|(?P<v>[^\s\"']+))")
_MOUNT_USER = re.compile(r"(?i)(?:^|,)username=(?P<u>[^,]+)")
_MOUNT_PASS = re.compile(r"(?i)(?:^|,)password=(?P<p>[^,]+)")
_UNC_HOST = re.compile(r"//(?P<h>[^/\s\"']+)/")
_CURL_CMD = re.compile(r"(?i)\bcurl\b(?P<args>[^\n|&]*)")
_CURL_USER = re.compile(r"(?:\s-u\s+|\s--user[=\s])(?P<u>[^:\s\"']+):(?P<p>[^\s\"']+)")
_CURL_URL = re.compile(r"https?://[^\s\"'<>]+")
_SSHPASS_CMD = re.compile(r"(?i)\bsshpass\b(?P<args>[^\n|&]*)")
_SSHPASS_PASS = re.compile(r"\s-p\s*(?P<p>[^\s\"']+)")
_SSHPASS_USERHOST = re.compile(r"(?<![\w.-])(?P<u>[a-z_][a-z0-9_.-]{0,31})@(?P<h>[a-z0-9][a-z0-9.-]+)", re.I)
_REDIS_CMD = re.compile(r"(?i)\bredis-cli\b(?P<args>[^\n|&]*)")
_REDIS_HOST = re.compile(r"(?:\s-h\s+|\s--host[=\s])(?P<h>[^\s\"']+)")
_REDIS_PASS = re.compile(r"(?:\s-a\s+|\s--pass[=\s])(?P<p>[^\s\"']+)")
# PEM private keys: 1.7B LLMs mangle multiline base64 blocks, so extract them verbatim
_PEM_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[A-Za-z0-9+/=\s:,-]|\\n){16,8000}?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
# Windows CMD: net user [/domain] NAME PASSWORD /add; net use \\HOST\share [PASSWORD] [/user:USER]
_NET_USER_CMD = re.compile(r"(?i)\bnet\s+user\b(?P<args>[^\n|&]*)")
_NET_USE_CMD = re.compile(r"(?i)\bnet\s+use\b(?P<args>[^\n|&]*)")
_NET_USE_HOST = re.compile(r"\\\\(?P<h>[^\\\s\"']+)\\")
_NET_USE_USER = re.compile(r"(?i)/user:(?P<u>[^\s\"']+)")
_SLACK_WEBHOOK = re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}")

_TOKEN_CONT = re.compile(r"[^\s\"'`,;<>(){}\[\]]")
_HOSTLIKE = re.compile(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", re.I)
_OVPN_REMOTE = re.compile(r"(?m)^\s*remote\s+(?P<h>\S+)")
_WIFI_SSID = re.compile(r"(?i)\b(?:ssid|сеть|network)\s+(?:называется\s+|[:=]\s*)(?P<ssid>[A-Za-z0-9_.-]{2,40})"
                        r"|\bwi-?fi\b[^.\n/]{0,30}?называется\s+(?P<ssid_ru>[A-Za-z0-9_.-]{2,40})")
_PLACEHOLDER = re.compile(r"(?i)(password|passwd|pass|pwd|user(name)?|login|secret|token|changeme|x+|"
                          r"<[^>]*>|\$\{[^}]*\})")
# DNS suffixes that make a dotted username look like a host; a "first.last" login (n.sokolova)
# has a surname after the dot, not a TLD
_HOST_TLDS = {
    "com", "net", "org", "ru", "su", "io", "co", "me", "info", "biz", "dev", "app", "cloud",
    "tech", "online", "site", "xyz", "pro", "name", "tv", "cc", "ws", "edu", "gov", "mil",
    "de", "fr", "uk", "cn", "jp", "in", "br", "au", "ca", "us", "eu", "local", "internal",
    "lan", "corp", "example", "test", "invalid", "localhost", "home", "arpa", "svc",
}


def _clean_username(username, secret, fragment=""):
    """The model sometimes puts the host or the password itself into "username"; drop those."""
    if not username:
        return None
    if "@" not in username and _HOSTLIKE.fullmatch(username):
        suffix = username.rsplit(".", 1)[-1].lower()
        if suffix in _HOST_TLDS or f"://{username}" in fragment or f"{username}:" in fragment:
            return None
    if secret and username.rstrip("!.?") == secret.rstrip("!.?"):
        return None
    return username


def _group_value(m):
    if m is None:
        return None
    for g in ("dq", "sq", "v"):
        if m.groupdict().get(g) is not None:
            return m.group(g)
    return None


_PLACEHOLDER_SUFFIX = re.compile(
    r"(?i)(?:[a-z0-9]+[_-])*(?:password|passwd|pass|pwd|secret|token|user(?:name)?|changeme|your[_-]?\w+)")


def _is_placeholder(secret):
    if not secret:
        return True
    if _PLACEHOLDER.fullmatch(secret):
        return True
    return bool(_PLACEHOLDER_SUFFIX.fullmatch(secret.strip("${}<>")))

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
    line: int | None
    secret: str | None
    kind: str
    score: float
    source: str                      # "cnn+llm" | "llm" | "cnn" | "kdbx" | "url" | "cli" | "connstr" | "pem" | "ssh" | "pgpass"
    username: str | None = None
    destination: str | None = None
    description: str | None = None
    record_type: str = "credential"  # "credential" | "artifact"
    container: str | None = None
    entry_path: str | None = None
    verified: bool | None = None
    metadata: dict | None = None

    def to_dict(self, mask_secret=True):
        d = asdict(self)
        if mask_secret and self.secret:
            return mask_fields(d, self.secret)
        return d


def mask(v):
    if v is None:
        return "-"
    return v[:3] + "*" * max(0, min(len(v) - 5, 12)) + v[-2:] if len(v) > 6 else "*" * len(v)


def mask_fields(value, secret):
    """Mask repeated copies of a record's secret in JSON-compatible values."""
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, mask(secret))
    if isinstance(value, dict):
        return {key: mask_fields(item, secret) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_fields(item, secret) for item in value]
    return value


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
        with open(path, "rb") as f:
            raw = f.read()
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
    def __init__(self, detector, analyzer=None, llm_min_cnn=0.05, llm_sweep=False, keep_cnn=False,
                 db_unlock=True, max_db_candidates=32, db_unlock_timeout=30.0,
                 db_total_timeout=300.0, db_kdf_limits=None, db_password=None, db_keyfile=None,
                 db_max_entries=DEFAULT_MAX_ENTRIES):
        """The CNN is the prefilter for text. KeePass databases are inventoried separately and
        linked to cross-file password/keyfile evidence; opening is cryptographically verified."""
        self.det = detector
        self.analyzer = analyzer
        self.llm_min_cnn = llm_min_cnn
        self.llm_sweep = llm_sweep
        self.keep_cnn = keep_cnn
        self.db_unlock = db_unlock
        self.max_db_candidates = max(1, int(max_db_candidates))
        self.db_unlock_timeout = max(0.1, float(db_unlock_timeout))
        self.db_total_timeout = max(0.1, float(db_total_timeout))
        self.db_limits = db_kdf_limits or KdfLimits()
        self.db_password = db_password
        self.db_keyfile = db_keyfile
        self.db_max_entries = max(1, int(db_max_entries))
        self._manual_key_material = None
        if db_keyfile:
            try:
                self._manual_key_material = load_keyfile(db_keyfile)
            except Exception:
                self._manual_key_material = None

    def iter_paths(self, paths, progress=None):
        """Yield (path, findings) file by file, then per discovered credential database."""
        paths = list(paths)
        inv = discover_inventory(paths, self.db_limits)
        if not inv.artifacts:
            for path in iter_files(paths):
                text = read_text(path)
                if not text or not text.strip():
                    continue
                if progress:
                    progress(path)
                yield path, self.scan_text(text, path)
            return

        evidence = EvidenceStore(inv)
        for path in iter_files(paths):
            text = read_text(path)
            if not text or not text.strip():
                continue
            evidence.add_text(path, text)
            if progress:
                progress(path)
            yield path, self.scan_text(text, path)

        for path, fs in self._scan_artifacts(inv, evidence, progress).items():
            if fs:
                yield path, fs

    def scan_file(self, path, context_paths=None):
        """Scan one file (including a binary store), optionally using sibling files as context."""
        target = os.path.normpath(path)
        roots = context_paths if context_paths is not None else [os.path.dirname(os.path.abspath(path))]
        return [f for f in self.scan_paths(roots) if os.path.normpath(f.file) == target]

    @staticmethod
    def _merge_attempts(attempts, budget):
        out, seen = [], set()
        for a in attempts:
            key = (a.password, a.key_material)
            if key in seen:
                continue
            seen.add(key)
            out.append(a)
            if len(out) >= budget:
                break
        return out

    def _build_attempts(self, pwds, key_items, manual_pw, manual_km):
        """Order (password, keyfile) combinations; budget counts actual KDF attempts."""
        manual_pws = [manual_pw] if manual_pw is not None else []
        manual_kms = [(manual_km, self.db_keyfile)] if manual_km is not None else []
        attempts = []
        if manual_pw is not None and manual_km is not None:
            attempts.append(Attempt(manual_pw, manual_km, self.db_keyfile))
        for mp in manual_pws:
            attempts.append(Attempt(mp, None, None))
        for km, label in manual_kms:
            attempts.append(Attempt(None, km, label))

        # Keyfile-only credentials are cheap to test first (a few KDF evaluations).
        for km, label in key_items[:2]:
            attempts.append(Attempt(None, km, label))
        # Then password-only and the strongest keyfile pairings, interleaved per password.
        for pw in pwds:
            attempts.append(Attempt(pw, None, None))
            for km, label in key_items[:2]:
                attempts.append(Attempt(pw, km, label))
        # Remaining keyfiles in combination with the best password candidates.
        for pw in pwds[:10]:
            for km, label in key_items[2:]:
                attempts.append(Attempt(pw, km, label))
        return self._merge_attempts(attempts, self.max_db_candidates)

    def _scan_artifacts(self, inv, evidence, progress=None):
        groups = {}
        opened = []
        started = time.monotonic()
        for a in inv.artifacts:
            if progress:
                progress(a.path)
            meta = dict(a.info)
            base_ver = ".".join(str(x) for x in meta["version"]) if meta.get("version") else "unknown"
            label = f"KeePass KDBX {base_ver}" if a.format == "kdbx" else "KeePass 1.x KDB"
            group = []
            groups[a.path] = group

            def set_artifact(status, reason=None, **extra_meta):
                meta.update(extra_meta)
                meta["status"] = status
                if reason:
                    meta["reason"] = reason
                desc = f"{label} ({status}"
                desc += f": {reason})" if reason else ")"
                group.insert(0, Finding(a.path, None, None, "credential_store", 1.0, "kdbx",
                                        description=desc, record_type="artifact",
                                        verified=True if status == "unlocked" else False,
                                        metadata=meta))

            if a.format != "kdbx":
                set_artifact("unsupported", "legacy .kdb opening is not supported (detection only)")
                continue

            det_pwds = evidence.password_candidates(a)
            kf_paths = evidence.keyfile_candidates(a)
            kf_map = evidence.load_key_material(kf_paths)
            key_items = [(kf_map[p], p) for p in kf_paths if p in kf_map]
            counts = f"{len(det_pwds)} password candidates, {len(key_items)} keyfiles"

            if not self.db_unlock:
                set_artifact("locked", f"auto-unlock disabled ({counts})")
                continue
            if a.info.get("kdf_safe") is not True:
                set_artifact("skipped", a.info.get("kdf_issue", "unsafe or unsupported KDF parameters"))
                continue
            if a.size > self.db_limits.max_db_bytes:
                set_artifact("skipped", f"database exceeds {self.db_limits.max_db_bytes} byte limit")
                continue
            elapsed = time.monotonic() - started
            if elapsed >= self.db_total_timeout:
                set_artifact("skipped", f"total database unlock time budget ({self.db_total_timeout:.0f}s) exhausted")
                continue

            pwds = list(det_pwds)
            llm_error = None
            context, raw_bodies = evidence.llm_context(a)
            if self.analyzer is not None and (context.strip() or pwds):
                header = (f"Database path: {a.path}\nDatabase file name: {os.path.basename(a.path)}\n"
                          f"Format: {label}; KDF: {a.info.get('kdf')}\n")
                try:
                    llm_pwds = [p for p in self.analyzer.analyze_db_context(header + context) if p in raw_bodies]
                    ordered = []
                    for p in llm_pwds + det_pwds:
                        if p not in ordered:
                            ordered.append(p)
                    pwds = ordered
                except Exception as e:
                    llm_error = type(e).__name__

            attempts = self._build_attempts(pwds, key_items, self.db_password, self._manual_key_material)
            remaining = max(0.1, self.db_total_timeout - (time.monotonic() - started))
            res = open_kdbx(
                a.path, attempts, timeout=min(self.db_unlock_timeout, remaining),
                max_entries=self.db_max_entries, max_file_bytes=self.db_limits.max_db_bytes,
                memory_limit_mb=max(1024, self.db_limits.max_kdf_memory_mb + 256),
            )
            if llm_error:
                meta["llm_context_error"] = llm_error
            meta["attempts"] = res.attempts_used

            if res.status != "unlocked" or res.attempt_index is None:
                set_artifact(res.status, res.reason or "no candidate unlocked the database",
                             candidate_counts={"passwords": len(pwds), "keyfiles": len(key_items)})
                continue

            used_attempt = attempts[res.attempt_index]
            method = "password+keyfile" if used_attempt.password is not None and used_attempt.key_material is not None \
                else "keyfile" if used_attempt.key_material is not None else "password"
            set_artifact("unlocked", attempts_used=res.attempts_used,
                         candidate_counts={"passwords": len(pwds), "keyfiles": len(key_items)},
                         keyfiles=[p for _, p in key_items], truncated_entries=res.truncated)
            group[0].metadata["unlock_method"] = method

            if used_attempt.password:
                group.append(Finding(
                    a.path, None, used_attempt.password, "password", 1.0, "kdbx",
                    destination=a.path, description="KeePass master password (verified by database unlock)",
                    container=a.path, verified=True,
                    metadata={"role": "master_password", "keyfile": used_attempt.keyfile},
                ))
            opened.append((a, group, res.entries, used_attempt))

        # Run Notes/custom-field analysis after all DB-context prompts so each LLM
        # task profile (and llama.cpp grammar/prefix) is used in contiguous batches.
        for a, group, entries, used_attempt in opened:
            seen = {(f.secret, f.username, f.destination, f.entry_path, f.record_type,
                     (f.metadata or {}).get("role")) for f in group}

            def remember(f):
                key = (f.secret, f.username, f.destination, f.entry_path, f.record_type,
                       (f.metadata or {}).get("role"))
                if key in seen:
                    return False
                seen.add(key)
                group.append(f)
                return True

            for entry in entries:
                title = entry.get("title") or "(untitled)"
                username = entry.get("username") or None
                password = entry.get("password") or None
                url = entry.get("url") or None
                ep = entry.get("entry_path")
                flags = []
                if entry.get("recycle_bin"):
                    flags.append("recycle bin")
                if entry.get("expired"):
                    flags.append("expired")
                flag_note = f" ({', '.join(flags)})" if flags else ""
                emeta = {"title": title, "recycle_bin": bool(entry.get("recycle_bin")),
                         "expired": bool(entry.get("expired"))}
                if password:
                    remember(Finding(a.path, None, password, "password", 1.0, "kdbx",
                                     username=username, destination=url,
                                     description=f"{title}{flag_note} (KeePass entry)",
                                     container=a.path, entry_path=ep, verified=True,
                                     metadata=dict(emeta, origin_field="password")))
                elif username:
                    remember(Finding(a.path, None, None, "login", 0.0, "kdbx",
                                     username=username, destination=url,
                                     description=f"{title}{flag_note} (login without password)",
                                     container=a.path, entry_path=ep, verified=True,
                                     metadata=dict(emeta, origin_field="login")))

                extra_texts = []
                if entry.get("notes") and entry["notes"].strip():
                    extra_texts.append(("notes", entry["notes"]))
                for k, v in (entry.get("custom") or {}).items():
                    if v and v.strip():
                        extra_texts.append((f"custom:{k}", f"{k}: {v}"))
                for field_source, txt in extra_texts:
                    try:
                        sub = self.scan_text(txt, a.path)
                    except Exception:
                        continue
                    for sf in sub:
                        sf.line = None
                        sf.container = a.path
                        sf.entry_path = ep
                        m = dict(sf.metadata or {})
                        m.update(emeta, origin_field=field_source)
                        if flags:
                            m["flags"] = flags
                        sf.metadata = m
                        remember(sf)

            group[0].metadata["entry_findings"] = sum(1 for f in group if f.record_type == "credential")
        return groups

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
        strong = [h for h in hits if h["score"] >= self.llm_min_cnn] if self.analyzer else []
        weak = [h for h in hits if h["score"] < self.llm_min_cnn
                and _KEYWORD.search(text[max(0, h["start"] - 250):h["end"] + 100])] if self.analyzer else []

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
            if _is_placeholder(secret):
                continue  # documentation patterns like scheme://user:password@host
            dest = m.group(0)
            if dest.startswith("jdbc:"):
                dest = dest.split("://", 1)[0] + "://" + text[m.start("h"):m.end()]
            add(Finding(path, _line_of(line_starts, m.start("v")), secret, "password",
                        round(self.det.classify([secret])[0]["score"], 3), "url",
                        m.group("u") or None, dest,
                        "credential in connection string"))

        def covered(pos, end):
            return any(pos < e and end > s for s, e in url_spans)

        def add_parsed(source, desc, pos, secret, username=None, dest=None, kind="password"):
            if not secret or _is_placeholder(secret) or covered(pos, pos + len(secret)):
                return
            url_spans.append((pos, pos + len(secret)))
            add(Finding(path, _line_of(line_starts, pos), secret, kind,
                        round(self.det.classify([secret])[0]["score"], 3), source,
                        username, dest, desc))

        for m in _PEM_KEY.finditer(text):
            add_parsed("pem", "inline private key block", m.start(), m.group(0), kind="private_key")

        for lm in re.finditer(r"[^\n]+", text):
            ls, line = lm.start(), lm.group()
            wm = _SLACK_WEBHOOK.search(line)
            if wm:
                add_parsed("url", "Slack incoming webhook", ls + wm.start(), wm.group(0),
                           dest="hooks.slack.com", kind="token")

            nm = _NET_USER_CMD.search(line)
            if nm:
                tokens = nm.group("args").split()
                pos_args = [(i, t.strip("\"'")) for i, t in enumerate(tokens) if not t.startswith("/")]
                if len(pos_args) >= 2:
                    ui, user = pos_args[0]
                    pi, pw = pos_args[1]
                    if not _is_placeholder(pw):
                        raw_tok = tokens[pi]
                        off = ls + nm.start("args") + nm.group("args").find(raw_tok) + (len(raw_tok) - len(raw_tok.lstrip("\"'")))
                        add_parsed("cli", "credential in net user command", off, pw, user)

            nm = _NET_USE_CMD.search(line)
            if nm:
                args = nm.group("args")
                um = _NET_USE_USER.search(args)
                hm = _NET_USE_HOST.search(args)
                tokens = [t for t in args.split() if not t.startswith("/") and ":" not in t[:2]]
                # drop the UNC share path and the bare drive letter (e.g. Z:)
                pos_pw = [t for t in tokens if not t.startswith("\\\\")]
                if um and pos_pw:
                    pw = pos_pw[-1].strip("\"'")
                    idx = args.rfind(pos_pw[-1])
                    add_parsed("cli", "credential in net use command", ls + nm.start("args") + idx + (len(pos_pw[-1]) - len(pos_pw[-1].lstrip("\"'"))),
                               pw, um.group("u"), hm.group("h") if hm else None)
            pm = _KV_CONN_PASS.search(line)
            hm = _KV_CONN_HOST.search(line)
            if pm and hm and ";" in line:
                um = _KV_CONN_USER.search(line)
                pw, user, host = _group_value(pm), _group_value(um), _group_value(hm)
                if not user or user == pw:
                    user = None
                add_parsed("connstr", "credential in key-value connection string",
                           ls + pm.start(), pw, user, host)

            mm = _MYSQL_CMD.search(line)
            if mm:
                args = mm.group("args")
                pm = _MYSQL_PASS.search(args)
                if pm:
                    hm, um = _MYSQL_HOST.search(args), _MYSQL_USER.search(args)
                    add_parsed("cli", "credential in database CLI command",
                               ls + mm.start("args") + pm.start("p"), pm.group("p"),
                               um.group("u") if um else None, hm.group("h") if hm else None)

            dm = _DOCKER_LOGIN.search(line)
            if dm and "--password-stdin" not in dm.group("args"):
                args = dm.group("args")
                pm = _DOCKER_PASS.search(args)
                um = _DOCKER_USER.search(args)
                if pm:
                    rest = _DOCKER_PASS.sub("", _DOCKER_USER.sub("", args))
                    hosts = [t for t in rest.split() if not t.startswith("-")]
                    add_parsed("cli", "docker registry login",
                               ls + dm.start("args") + pm.start("p"), pm.group("p"),
                               um.group("u") if um else None, hosts[0] if hosts else None)

            mm = _MOUNT_CMD.search(line)
            if mm:
                args = mm.group("args")
                om = _MOUNT_OPTS.search(args)
                if om:
                    opts = _group_value(om)
                    pm, um, hm = _MOUNT_PASS.search(opts), _MOUNT_USER.search(opts), _UNC_HOST.search(args)
                    if pm:
                        g = next(g for g in ("dq", "sq", "v") if om.group(g) is not None)
                        pos = ls + mm.start("args") + om.start(g) + pm.start("p")
                        add_parsed("cli", "mount share credentials", pos,
                                   pm.group("p"), um.group("u") if um else None,
                                   hm.group("h") if hm else None)

            cm = _CURL_CMD.search(line)
            if cm:
                args = cm.group("args")
                um = _CURL_USER.search(args)
                if um:
                    url = _CURL_URL.search(args)
                    add_parsed("cli", "HTTP basic auth in curl command",
                               ls + cm.start("args") + um.start("p"), um.group("p"),
                               um.group("u"), url.group(0) if url else None)

            sm = _SSHPASS_CMD.search(line)
            if sm:
                args = sm.group("args")
                pm = _SSHPASS_PASS.search(args)
                if pm:
                    uh = _SSHPASS_USERHOST.search(args)
                    add_parsed("cli", "ssh password via sshpass",
                               ls + sm.start("args") + pm.start("p"), pm.group("p"),
                               uh.group("u") if uh else None, uh.group("h") if uh else None)

            rm = _REDIS_CMD.search(line)
            if rm:
                args = rm.group("args")
                pm = _REDIS_PASS.search(args)
                if pm:
                    hm = _REDIS_HOST.search(args)
                    add_parsed("cli", "credential in redis-cli command",
                               ls + rm.start("args") + pm.start("p"), pm.group("p"),
                               None, hm.group("h") if hm else None)

        for m in _SSH_CRED.finditer(text):
            if not covered(m.start("u"), m.end("h")) and not any(
                    f.username == m.group("u") and f.destination == m.group("h") and f.secret for f in out):
                add(Finding(path, _line_of(line_starts, m.start("u")), None, "login",
                            0.0, "ssh", m.group("u"), m.group("h"),
                            "login without password (key-based auth?)"))

        # .pgpass-style lines: host:port:database:user:password, split exactly in code
        for m in _PGPASS.finditer(text):
            url_spans.append((m.start(), m.end()))
            secret = m.group("v")
            if _is_placeholder(secret):
                continue
            add(Finding(path, _line_of(line_starts, m.start("v")), secret, "password",
                        round(self.det.classify([secret])[0]["score"], 3), "pgpass",
                        m.group("u"), m.group("h"),
                        f"pgpass entry, database {m.group('db')}"))

        if self.analyzer is None:
            for h in hits:
                if covered(h["start"], h["end"]) or _is_placeholder(h["value"]):
                    continue
                add(Finding(path, _line_of(line_starts, h["start"]), h["value"], h["type"],
                            round(h["score"], 3), "cnn"))
            return out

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
                if secret and re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s\"']+@", secret):
                    continue  # scheme://user@host (e.g. a Sentry DSN public key) carries no password
                if secret and covered(pos, pos + len(secret)):
                    continue  # already reported by the URL parser
                username = _clean_username(fix_username(e["username"], frag), secret, frag)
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
                if secret and username is None:
                    # anonymous secret (wifi, shared): an SSID named next to the secret wins when
                    # the model's destination is from another line/paragraph; otherwise use the
                    # only host on the secret's own line
                    sm = _WIFI_SSID.search(frag)
                    if sm:
                        ls = text.rfind("\n", 0, pos) + 1
                        le = text.find("\n", pos)
                        le = le if le >= 0 else len(text)
                        ssid_val = sm.group("ssid") or sm.group("ssid_ru")
                        same_line = dest and dest in text[ls:le]
                        ssid_pos = frag.find(ssid_val)
                        ssid_line = ""
                        if ssid_pos >= 0:
                            a = text.rfind("\n", 0, wstart + ssid_pos) + 1
                            b = text.find("\n", wstart + ssid_pos)
                            ssid_line = text[a:b if b >= 0 else len(text)]
                        if dest is None or (not same_line and dest not in ssid_line):
                            dest = ssid_val
                    elif dest is None:
                        ls = text.rfind("\n", 0, pos) + 1
                        le = text.find("\n", pos)
                        hosts = {m.group(0) for m in _HOST_TOKEN.finditer(text[ls:le if le >= 0 else len(text)])}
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
