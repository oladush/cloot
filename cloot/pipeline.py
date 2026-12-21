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
    line: int | None
    secret: str | None
    kind: str
    score: float
    source: str                      # "cnn+llm" | "llm" | "cnn" | "kdbx" | "url" | "ssh" | "pgpass"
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
        if mask_secret and self.secret is not None:
            d["secret"] = mask(self.secret)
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
