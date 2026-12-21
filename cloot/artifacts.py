"""Cross-file discovery of credential stores and evidence linking."""
from __future__ import annotations

import bisect
import os
import re
from dataclasses import dataclass, field

from .candidates import extract as extract_candidates
from .kdbx import KdfLimits, KdbxProbe, MAX_KEYFILE_BYTES, load_keyfile, probe_kdbx

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".cache",
              "models", "bonsai-8b", "onnx"}

_DB_KEYWORD = re.compile(
    r"(?i)(keepass|мастер[\s_-]*парол|master[\s_-]*pass|passphrase|password[\s_-]*db|"
    r"password\s+database|база\s+парол|хранилищ\w*\s+парол|key[\s_-]?file)")
_PASS_KEYWORD = re.compile(
    r"(?i)(парол|passw|passwd|\bpwd\b|passphrase|мастер|master[\s_-]*key|секрет|secret|keyfile)")
_LOCAL_KEYWORD = re.compile(
    r"(?i)(парол|passw|passwd|passphrase|мастер|keepass|keyfile|база\s+парол)")
_PLACEHOLDER = re.compile(
    r"(?i)(password|passwd|pass|changeme|change[-_ ]?me|x{3,}|your[-_ ]?(password|pass)|"
    r"placeholder|<[^>]+>|null|none|true|false)")
_ENV_REF = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_]+%|os\.environ.*)$")

_REF_TOKEN = re.compile(r"[\w./\\-]{3,}", re.U)
_KEYFILE_TOKEN = re.compile(r"[\w./\\-]+\.key(?:x)?\b", re.I)
_PASS_ASSIGN = re.compile(
    r"(?i)(?:master[\s_-]*pass(?:word)?|passw(?:or)?d|passwd|pwd|парол\w*|мастер[\s_-]*парол\w*)"
    r"\s*(?:[:=]|—|--|-)\s*(?:\"(?P<dq>[^\"\n]{1,256})\"|'(?P<sq>[^'\n]{1,256})'|(?P<plain>[^\s,;#]{1,256}))")


@dataclass
class Artifact:
    path: str
    format: str
    size: int
    info: dict
    header_comment: str | None = None


@dataclass
class Inventory:
    artifacts: list[Artifact] = field(default_factory=list)
    keyfiles: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    source: str
    start_line: int
    end_line: int
    text: str
    score: float


def _walk_files(paths):
    seen = set()
    for p in paths:
        if os.path.isfile(p):
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                yield os.path.normpath(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in sorted(dirs) if d not in _SKIP_DIRS]
                for name in sorted(files):
                    full = os.path.normpath(os.path.join(root, name))
                    try:
                        if not os.path.isfile(full):
                            continue
                        real = os.path.realpath(full)
                    except OSError:
                        continue
                    if real not in seen:
                        seen.add(real)
                        yield full


def discover_inventory(paths, limits: KdfLimits | None = None) -> Inventory:
    limits = limits or KdfLimits()
    inv = Inventory()
    for path in _walk_files(paths):
        try:
            sz = os.path.getsize(path)
        except OSError:
            continue
        ext = os.path.splitext(path)[1].lower()
        if ext in (".key", ".keyx") and 0 < sz <= MAX_KEYFILE_BYTES:
            inv.keyfiles.append(path)
        try:
            probe: KdbxProbe | None = probe_kdbx(path, limits)
        except Exception:
            probe = None
        if probe is not None:
            inv.artifacts.append(Artifact(probe.path, probe.format, probe.size,
                                          probe.info, probe.header_comment))
    inv.artifacts.sort(key=lambda a: a.path)
    inv.keyfiles = sorted(set(inv.keyfiles))
    return inv


def _clean_ref(raw: str) -> str:
    s = raw.strip().strip("\"'`<>")
    s = s.rstrip(".,;)")
    return s.replace("\\", "/")


class EvidenceStore:
    """Bounded cross-file evidence, password candidates and keyfile links per artifact."""

    def __init__(self, inventory: Inventory):
        self.inventory = inventory
        self.artifacts = inventory.artifacts
        self.keyfiles = inventory.keyfiles
        self.evidence: dict[str, list[Evidence]] = {a.path: [] for a in self.artifacts}
        self.candidates: dict[str, dict[str, float]] = {a.path: {} for a in self.artifacts}
        self.key_scores: dict[str, dict[str, float]] = {a.path: {} for a in self.artifacts}
        self.by_dir: dict[str, list[int]] = {}
        self.basename_index: dict[str, list[int]] = {}
        self.stem_index: dict[str, list[int]] = {}
        self.kf_basename_index: dict[str, list[str]] = {}

        for i, a in enumerate(self.artifacts):
            self.by_dir.setdefault(os.path.dirname(os.path.normpath(a.path)), []).append(i)
            base = os.path.basename(a.path).lower()
            self.basename_index.setdefault(base, []).append(i)
            stem = os.path.splitext(base)[0]
            if len(stem) >= 4:
                self.stem_index.setdefault(stem, []).append(i)
            if a.header_comment and a.header_comment.strip():
                self._add_snippet(i, f"{a.path} [public header comment]", 1, 1,
                                 a.header_comment[:1000], 5.0)

        for k in self.keyfiles:
            self.kf_basename_index.setdefault(os.path.basename(k).lower(), []).append(k)

    def _resolve_keyfile(self, ref: str, source: str, artifact: Artifact) -> str | None:
        ref = _clean_ref(ref)
        if not ref:
            return None
        ref_base = os.path.basename(ref).lower()
        matches = self.kf_basename_index.get(ref_base, [])
        if not matches:
            return None
        src_dir = os.path.dirname(os.path.normpath(source))
        db_dir = os.path.dirname(os.path.normpath(artifact.path))
        ref_norm = ref.lower().lstrip("/")

        def rank(k):
            kn = os.path.normpath(k).lower().replace(os.sep, "/")
            score = 0
            if kn.endswith("/" + ref_norm) or kn == ref_norm:
                score += 10
            d = os.path.dirname(os.path.normpath(k))
            if d == src_dir:
                score += 6
            if d == db_dir:
                score += 5
            return -score, k

        return sorted(matches, key=rank)[0]

    def _add_snippet(self, idx: int, source: str, lo: int, hi: int,
                     text: str, score: float, centers=()) -> None:
        path = self.artifacts[idx].path
        lst = self.evidence[path]
        if len(lst) >= 80 or len(text) > 4000:
            text = text[:4000]
        key = (source, lo, hi)
        for e in lst:
            if (e.source, e.start_line, e.end_line) == key:
                if score > e.score:
                    e.score = score
                break
        else:
            if len(lst) < 80:
                lst.append(Evidence(source, lo, hi, text, score))
        self._extract_into(idx, text, score, centers)

    def _extract_into(self, idx: int, text: str, evidence_score: float, centers=()) -> None:
        found: dict[str, float] = {}
        basename = os.path.basename(self.artifacts[idx].path).lower()
        centers = [c for c in centers if c is not None]

        def proximity(pos):
            if not centers:
                return 1.0
            dist = min(abs(pos - c) for c in centers)
            if dist <= 120:
                return 9.0
            if dist <= 300:
                return 5.0
            if dist <= 800:
                return 1.5
            return 0.0

        def consider(v: str, pos: int, bonus: float = 0.0):
            if not v or len(v) > 512 or _PLACEHOLDER.fullmatch(v) or _ENV_REF.match(v):
                return
            if v.lower() in (basename, "the", "and", "keyfile", "keepass", "password", "пароль"):
                return
            score = bonus + proximity(pos)
            if re.search(r"[0-9]", v):
                score += 1
            if re.search(r"[^A-Za-zА-Яа-я0-9\s]", v):
                score += 1
            if len(v) > 40 and re.fullmatch(r"[A-Za-z0-9+/=_.:-]+", v):
                score -= 2
            found[v] = max(found.get(v, -100.0), score)

        for m in _PASS_ASSIGN.finditer(text):
            for gname in ("dq", "sq", "plain"):
                v = m.group(gname)
                if v is not None:
                    consider(v, m.start(gname), 6.0)
                    break

        cands = extract_candidates(text)
        for c in cands:
            if len(c.value) > 512:
                continue
            around = text[max(0, c.start - 100):min(len(text), c.end + 40)]
            bonus = 1.0
            if _PASS_KEYWORD.search(around):
                bonus += 3.0
            if text[max(0, c.start - 1):c.start] in ("\"", "'", "`"):
                bonus += 0.5
            consider(c.value, c.start, bonus)

        target = self.candidates[self.artifacts[idx].path]
        for v, score in found.items():
            weighted = score + min(evidence_score, 12.0) * 0.25
            if len(target) < 20000 or v in target or weighted >= 5.0:
                if v not in target or weighted > target[v]:
                    target[v] = weighted

    def add_text(self, source: str, text: str) -> None:
        if not self.artifacts or not text:
            return
        starts = [0]
        ends = []
        for m in re.finditer("\n", text):
            starts.append(m.end())
            ends.append(m.end())
        ends.append(len(text))
        norm_source_dir = os.path.dirname(os.path.normpath(source))
        line_windows: dict[int, list[list]] = {}

        def add_line_window(idx: int, center: int, radius: int, score: float):
            li = max(0, bisect.bisect_right(starts, center) - 1)
            lo = max(0, li - radius)
            hi = min(len(starts) - 1, li + radius)
            arr = line_windows.setdefault(idx, [])
            for item in arr:
                a, b = item[0], item[1]
                if lo <= b and hi >= a:
                    item[0], item[1] = min(a, lo), max(b, hi)
                    item[2] = max(item[2], score)
                    if center not in item[3]:
                        item[3].append(center)
                    return
            if len(arr) < 30:
                arr.append([lo, hi, score, [center]])

        for m in _REF_TOKEN.finditer(text):
            raw_tok = m.group()
            tok = _clean_ref(raw_tok).lower()
            if not tok:
                continue
            base = os.path.basename(tok)
            exact_idxs = set(self.basename_index.get(base, ()))
            stem_idxs = set(self.stem_index.get(base, ()))
            all_idxs = exact_idxs | stem_idxs
            if not all_idxs:
                continue
            local_ctx = text[max(0, m.start() - 250):min(len(text), m.end() + 250)]
            has_kw = bool(_DB_KEYWORD.search(local_ctx) or _PASS_KEYWORD.search(local_ctx))
            for idx in all_idxs:
                a = self.artifacts[idx]
                same_dir = os.path.dirname(os.path.normpath(a.path)) == norm_source_dir
                if idx in stem_idxs and idx not in exact_idxs and not (has_kw or same_dir):
                    continue
                if idx in exact_idxs:
                    score = 9.0 + (3.0 if "/" in tok or "\\" in raw_tok else 0.0) + (2.0 if has_kw else 0.0)
                else:
                    score = 3.0 + (2.0 if has_kw else 0.0)
                if same_dir:
                    score += 2.0
                add_line_window(idx, m.start(), 2, score)

        # Files sitting next to a database often mention its password without naming the file.
        nearby_idxs = self.by_dir.get(norm_source_dir, [])
        if nearby_idxs:
            for m in _LOCAL_KEYWORD.finditer(text):
                for idx in nearby_idxs:
                    add_line_window(idx, m.start(), 2, 4.0 if _DB_KEYWORD.search(text[max(0, m.start() - 60):m.end() + 60]) else 2.5)

        for idx, wins in line_windows.items():
            wins.sort(key=lambda w: w[0])
            merged: list[list] = []
            for lo, hi, sc, centers in wins:
                if merged and lo <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], hi)
                    merged[-1][2] = max(merged[-1][2], sc)
                    for c in centers:
                        if c not in merged[-1][3]:
                            merged[-1][3].append(c)
                else:
                    merged.append([lo, hi, sc, list(centers)])
            for lo, hi, sc, centers in merged[:30]:
                s = starts[lo]
                hi_c = min(hi, len(ends) - 1)
                e = ends[hi_c]
                local_centers = [c - s for c in centers if s <= c <= e]
                if e - s > 2400:
                    e = s + 2400
                snippet = text[s:e]
                self._add_snippet(idx, source, lo + 1, hi_c + 1, snippet, sc, local_centers)
                target = self.key_scores[self.artifacts[idx].path]
                for km in _KEYFILE_TOKEN.finditer(snippet):
                    kpath = self._resolve_keyfile(km.group(), source, self.artifacts[idx])
                    if kpath:
                        dist = min((abs(km.start() - c) for c in local_centers), default=1000)
                        target[kpath] = max(target.get(kpath, 0.0), sc + (5.0 if dist <= 150 else 0.0))

        # Link keyfiles sharing the database's stem, or sitting directly beside it.
        for idx, a in enumerate(self.artifacts):
            db_dir = os.path.dirname(os.path.normpath(a.path))
            db_stem = os.path.splitext(os.path.basename(a.path))[0].lower()
            t = self.key_scores[a.path]
            for k in self.keyfiles:
                kd = os.path.dirname(os.path.normpath(k))
                kb = os.path.basename(k).lower()
                if kd == db_dir and (kb.startswith(db_stem) or kb in ("keyfile.keyx", "keepass.key", "key.key")):
                    t.setdefault(k, 4.0)

    def keyfile_candidates(self, artifact: Artifact, limit: int = 8) -> list[str]:
        ranked = sorted(self.key_scores[artifact.path].items(), key=lambda kv: (-kv[1], kv[0]))
        out = [k for k, _ in ranked]
        db_dir = os.path.dirname(os.path.normpath(artifact.path))
        for k in self.keyfiles:
            if k not in out and os.path.dirname(os.path.normpath(k)) == db_dir:
                out.append(k)
        return out[:limit]

    def password_candidates(self, artifact: Artifact) -> list[str]:
        d = self.candidates[artifact.path]
        return [v for v, _ in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))]

    def llm_context(self, artifact: Artifact, max_chars: int = 7000) -> tuple[str, str]:
        ev = sorted(self.evidence[artifact.path], key=lambda e: (-e.score, e.source, e.start_line))
        parts, raw_parts, used = [], [], 0
        for e in ev:
            block = (f"\n<<<EVIDENCE file={e.source} lines={e.start_line}-{e.end_line}>>>\n"
                     f"{e.text}\n<<<END EVIDENCE>>>\n")
            if parts and used + len(block) > max_chars:
                continue
            block = block[:max_chars - used]
            parts.append(block)
            raw_parts.append(e.text)
            used += len(block)
            if used >= max_chars:
                break
        return "".join(parts), "\n".join(raw_parts)

    def load_key_material(self, paths: list[str]) -> dict[str, bytes]:
        out = {}
        for p in paths:
            try:
                out[p] = load_keyfile(p)
            except Exception:
                continue
        return out
