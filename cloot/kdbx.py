"""KeePass artifact inspection and isolated KDBX opening.

Header parsing and KDF policy checks run in the main process before any key
derivation. Decryption/decompression runs in a fresh Python subprocess with a
wall timeout and an address-space limit so hostile KDF parameters, corrupt
containers or decompression bombs cannot take down the scanner.
"""
from __future__ import annotations

import base64
import hashlib
import io
import os
import pickle
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

SIG1 = b"\x03\xd9\xa2\x9a"
SIG2_KDBX = b"\x67\xfb\x4b\xb5"
SIG2_KDB = b"\x67\xfb\x4b\x65"

KDF_AES = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
KDF_ARGON2D = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
KDF_ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")

CIPHERS = {
    bytes.fromhex("31c1f2e6bf714350be5805216afc5aff"): "aes256",
    bytes.fromhex("ad68f29f576f4bb9a36ad47af965346c"): "twofish",
    bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a"): "chacha20",
}

MAX_KEYFILE_BYTES = 1_048_576
DEFAULT_MAX_DB_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_HEADER_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_AES_ROUNDS = 100_000_000
DEFAULT_MAX_KDF_MEMORY_MB = 256
DEFAULT_MAX_KDF_ITERATIONS = 100
DEFAULT_MAX_ARGON2_PARALLELISM = 32
DEFAULT_MAX_ENTRIES = 20_000
DEFAULT_MAX_XML_BYTES = 64 * 1024 * 1024
_RESERVED_FIELDS = {"Title", "UserName", "Password", "URL", "Notes"}


class HeaderError(ValueError):
    """Malformed, truncated or unsupported KDBX header."""


class _LimitExceeded(Exception):
    pass


@dataclass(frozen=True)
class KdfLimits:
    max_kdf_memory_mb: int = DEFAULT_MAX_KDF_MEMORY_MB
    max_kdf_iterations: int = DEFAULT_MAX_KDF_ITERATIONS
    max_aes_rounds: int = DEFAULT_MAX_AES_ROUNDS
    max_argon2_parallelism: int = DEFAULT_MAX_ARGON2_PARALLELISM
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES
    max_db_bytes: int = DEFAULT_MAX_DB_BYTES


@dataclass
class KdbxProbe:
    path: str
    size: int
    format: str
    info: dict
    header_comment: str | None = None


@dataclass(frozen=True)
class Attempt:
    password: str | None
    key_material: bytes | None = None
    keyfile: str | None = None


@dataclass
class UnlockResult:
    status: str
    entries: list[dict] = field(default_factory=list)
    attempt_index: int | None = None
    attempts_used: int = 0
    truncated: bool = False
    reason: str | None = None


def _read_exact(f, n: int) -> bytes:
    b = f.read(n)
    if len(b) != n:
        raise HeaderError("truncated header")
    return b


def _variant_int(item, name: str) -> int:
    if item is None:
        raise HeaderError(f"missing KDF parameter {name}")
    typ, raw = item
    formats = {0x04: ("<I", 4), 0x05: ("<Q", 8), 0x0C: ("<i", 4), 0x0D: ("<q", 8)}
    if typ not in formats or len(raw) != formats[typ][1]:
        raise HeaderError(f"invalid KDF parameter {name}")
    v = struct.unpack(formats[typ][0], raw)[0]
    if v < 0:
        raise HeaderError(f"negative KDF parameter {name}")
    return v


def _parse_variant_dict(buf: bytes) -> dict:
    if len(buf) < 3:
        raise HeaderError("truncated variant dictionary")
    pos = 2
    out = {}
    while pos < len(buf):
        typ = buf[pos]
        pos += 1
        if typ == 0:
            return out
        if pos + 8 > len(buf):
            raise HeaderError("truncated variant dictionary item")
        klen = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        if klen == 0 or klen > 1024 or pos + klen + 4 > len(buf):
            raise HeaderError("invalid variant dictionary key length")
        key = buf[pos:pos + klen].decode("utf-8")
        pos += klen
        vlen = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        if vlen > len(buf) - pos or vlen > DEFAULT_MAX_HEADER_BYTES:
            raise HeaderError("invalid variant dictionary value length")
        raw = buf[pos:pos + vlen]
        pos += vlen
        if key in out:
            raise HeaderError("duplicate variant dictionary key")
        out[key] = (typ, raw)
        if len(out) > 128:
            raise HeaderError("too many variant dictionary keys")
    raise HeaderError("unterminated variant dictionary")


def _bytes_param(d: dict, key: str, size: int | None = None) -> bytes:
    item = d.get(key)
    if item is None or item[0] != 0x42:
        raise HeaderError(f"missing KDF byte parameter {key}")
    val = item[1]
    if size is not None and len(val) != size:
        raise HeaderError(f"invalid size for {key}")
    return val


def probe_kdbx(path: str, limits: KdfLimits | None = None) -> KdbxProbe | None:
    """Identify a KeePass file by magic bytes and inspect its public header safely."""
    limits = limits or KdfLimits()
    try:
        size = os.path.getsize(path)
        if size < 12:
            return None
        with open(path, "rb") as f:
            start = _read_exact(f, 12)
            if start[:4] != SIG1:
                return None
            if start[4:8] == SIG2_KDB:
                return KdbxProbe(path, size, "kdb", {"format": "kdb"})
            if start[4:8] != SIG2_KDBX:
                return None
            minor, major = struct.unpack("<HH", start[8:12])
            width = 2 if major == 3 else 4 if major == 4 else None
            if width is None:
                return KdbxProbe(path, size, "kdbx", {
                    "format": "kdbx", "version": [major, minor],
                    "kdf_safe": False, "kdf_issue": f"unsupported KDBX version {major}.{minor}",
                })
            fields = {}
            used = 12
            ended = False
            while True:
                prefix = _read_exact(f, 1 + width)
                used += len(prefix)
                fid = prefix[0]
                n = struct.unpack("<H" if width == 2 else "<I", prefix[1:])[0]
                used += n
                if used > limits.max_header_bytes or n > limits.max_header_bytes:
                    raise HeaderError("header exceeds size limit")
                data = _read_exact(f, n)
                if fid == 0:
                    if n > 16:
                        raise HeaderError("oversized end header field")
                    ended = True
                    break
                if fid in fields or len(fields) > 64:
                    raise HeaderError("duplicate or excessive header fields")
                fields[fid] = data

            if not ended or 2 not in fields or 4 not in fields:
                raise HeaderError("missing mandatory KDBX header fields")
            cipher = CIPHERS.get(fields[2])
            if cipher is None:
                raise HeaderError("unsupported cipher")
            if 3 in fields and len(fields[3]) != 4:
                raise HeaderError("invalid compression flags field")
            compression = bool(struct.unpack("<I", fields.get(3, b"\0\0\0\0"))[0])
            info = {
                "format": "kdbx",
                "version": [major, minor],
                "cipher": cipher,
                "compression": compression,
                "kdf_safe": False,
            }
            if major == 3:
                if len(fields[4]) != 32 or len(fields.get(5, b"")) != 32 or len(fields.get(6, b"")) != 8:
                    raise HeaderError("invalid KDBX 3 KDF fields")
                rounds = struct.unpack("<Q", fields[6])[0]
                info.update(kdf="aeskdf", aes_rounds=rounds)
                issue = None
                if rounds == 0 or rounds > limits.max_aes_rounds:
                    issue = f"AES-KDF rounds {rounds} exceed limit {limits.max_aes_rounds}"
            else:
                kdf_params = _parse_variant_dict(fields.get(11, b""))
                kid = _bytes_param(kdf_params, "$UUID", 16)
                salt = _bytes_param(kdf_params, "S")
                if kid == KDF_AES:
                    rounds = _variant_int(kdf_params.get("R"), "R")
                    info.update(kdf="aeskdf", aes_rounds=rounds)
                    issue = None if 0 < rounds <= limits.max_aes_rounds else \
                        f"AES-KDF rounds {rounds} exceed limit {limits.max_aes_rounds}"
                elif kid in (KDF_ARGON2D, KDF_ARGON2ID):
                    if len(salt) < 8:
                        raise HeaderError("Argon2 salt too short")
                    mem = _variant_int(kdf_params.get("M"), "M")
                    iters = _variant_int(kdf_params.get("I"), "I")
                    par = _variant_int(kdf_params.get("P"), "P")
                    ver = _variant_int(kdf_params.get("V"), "V")
                    info.update(kdf="argon2id" if kid == KDF_ARGON2ID else "argon2",
                                kdf_memory_bytes=mem, kdf_iterations=iters,
                                kdf_parallelism=par, kdf_version=ver)
                    issue = None
                    if par < 1 or par > limits.max_argon2_parallelism:
                        issue = f"Argon2 parallelism {par} outside allowed limit"
                    elif mem < 8192 * par or mem > limits.max_kdf_memory_mb * 1024 * 1024:
                        issue = f"Argon2 memory {mem // (1024 * 1024)} MiB outside allowed limit"
                    elif iters < 1 or iters > limits.max_kdf_iterations:
                        issue = f"Argon2 iterations {iters} exceed limit {limits.max_kdf_iterations}"
                    elif ver not in (16, 19):
                        issue = f"unsupported Argon2 version {ver}"
                else:
                    raise HeaderError("unsupported KDF UUID")
            info["kdf_safe"] = issue is None
            if issue:
                info["kdf_issue"] = issue
            comment = fields.get(1, b"").decode("utf-8", "replace")[:1000] if 1 in fields else None
            return KdbxProbe(path, size, "kdbx", info, comment)
    except Exception as e:
        try:
            sz = os.path.getsize(path)
        except OSError:
            sz = 0
        return KdbxProbe(path, sz, "kdbx", {
            "format": "kdbx", "kdf_safe": False,
            "kdf_issue": f"unreadable KDBX header: {e}",
        })


def normalize_keyfile(data: bytes) -> bytes:
    """Convert any supported KeePass keyfile to the 32-byte key material pykeepass expects."""
    if not data or len(data) > MAX_KEYFILE_BYTES:
        raise ValueError("empty or oversized keyfile")
    if data.lstrip().startswith(b"<"):
        from defusedxml import ElementTree as ET
        root = ET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)

        def child(elem, name):
            for c in elem:
                if c.tag.rsplit("}", 1)[-1] == name:
                    return c
            return None

        meta = child(root, "Meta")
        ver = (child(meta, "Version").text or "").strip() if meta is not None and child(meta, "Version") is not None else ""
        key_el = child(root, "Key")
        data_el = child(key_el, "Data") if key_el is not None else None
        if data_el is None:
            raise ValueError("XML keyfile has no Key/Data")
        text = (data_el.text or "").strip()
        if ver.startswith("1.0"):
            raw = base64.b64decode(text, validate=True)
        elif ver.startswith("2.0"):
            raw = bytes.fromhex(text)
            expected = bytes.fromhex(data_el.attrib.get("Hash", ""))
            if len(expected) != 4 or hashlib.sha256(raw).digest()[:4] != expected:
                raise ValueError("keyfile hash mismatch")
        else:
            raise ValueError("unsupported XML keyfile version")
        if len(raw) != 32:
            raise ValueError("unexpected XML keyfile key length")
        return raw
    if len(data) == 32:
        return data
    if len(data) == 64:
        try:
            raw = bytes.fromhex(data.decode("ascii"))
            if len(raw) == 32 and b"".join(f"{b:02x}".encode() for b in raw).lower() == data.lower():
                return raw
        except (UnicodeDecodeError, ValueError):
            pass
    return hashlib.sha256(data).digest()


def load_keyfile(path: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read(MAX_KEYFILE_BYTES + 1)
    return normalize_keyfile(data)


def open_kdbx(path: str, attempts: list[Attempt], timeout: float = 30.0,
              max_entries: int = DEFAULT_MAX_ENTRIES,
              max_file_bytes: int = DEFAULT_MAX_DB_BYTES,
              memory_limit_mb: int = 1024,
              max_xml_bytes: int = DEFAULT_MAX_XML_BYTES) -> UnlockResult:
    """Try candidate (password, key_material) pairs in a resource-limited subprocess."""
    if not attempts:
        return UnlockResult("locked", reason="no candidate passwords or keyfiles found")
    try:
        size = os.path.getsize(path)
        if size > max_file_bytes:
            return UnlockResult("skipped", reason=f"database is larger than {max_file_bytes} bytes")
        with open(path, "rb") as f:
            db_bytes = f.read(max_file_bytes + 1)
        if len(db_bytes) > max_file_bytes:
            return UnlockResult("skipped", reason=f"database is larger than {max_file_bytes} bytes")
    except OSError as e:
        return UnlockResult("error", reason=f"cannot read database ({type(e).__name__})")

    try:
        from pykeepass import PyKeePass  # noqa: F401
    except ImportError:
        return UnlockResult("unavailable", reason="install cloot[keepass] to unlock KeePass databases")

    payload = pickle.dumps((db_bytes, [(a.password, a.key_material) for a in attempts],
                            max_entries, max(256, int(memory_limit_mb)),
                            max(1024 * 1024, int(max_xml_bytes))))
    proc = subprocess.Popen(
        [sys.executable, "-m", "cloot.kdbx"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        out, _ = proc.communicate(input=payload, timeout=max(0.1, timeout))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return UnlockResult("timeout", reason=f"unlock exceeded {timeout:.0f}s timeout")
    if proc.returncode != 0 or not out:
        return UnlockResult("error", attempts_used=len(attempts),
                            reason="database parser worker exited abnormally")
    try:
        data = pickle.loads(out)
    except Exception:
        return UnlockResult("error", attempts_used=len(attempts),
                            reason="invalid response from database parser worker")
    status = data.get("status", "error")
    return UnlockResult(
        status=status,
        entries=data.get("entries", []),
        attempt_index=data.get("attempt_index"),
        attempts_used=data.get("attempts_used", 0),
        truncated=bool(data.get("truncated")),
        reason=data.get("reason"),
    )


def _clean_field(value, limit: int) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value[:limit]


def _extract_entries(kp, max_entries: int) -> tuple[list[dict], bool]:
    root = kp.tree.getroot()
    meta = root.find("Meta")
    rec_raw = None
    if meta is not None and meta.findtext("RecycleBinUUID"):
        try:
            rec_raw = base64.b64decode(meta.findtext("RecycleBinUUID"))
        except Exception:
            rec_raw = None

    root_group = root.find("Root/Group")
    if root_group is None:
        return [], False

    def group_uuid(elem):
        t = elem.findtext("UUID")
        if not t:
            return None
        try:
            return base64.b64decode(t)
        except Exception:
            return None

    out = []
    budget = 16 * 1024 * 1024
    truncated = False
    now = datetime.now(timezone.utc)

    def expired(elem) -> bool:
        times = elem.find("Times")
        if times is None or times.findtext("Expires") != "True":
            return False
        raw = times.findtext("ExpiryTime")
        if not raw:
            return False
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return now > dt
        except ValueError:
            return False

    stack = [(root_group, (), group_uuid(root_group) == rec_raw and rec_raw is not None)]
    while stack:
        group_el, group_names, in_recycle = stack.pop()
        children = list(group_el)
        for child in reversed(children):
            if child.tag == "Group":
                name = (child.findtext("Name") or "").replace("/", "_")[:128]
                u = group_uuid(child)
                rec = in_recycle or (rec_raw is not None and u == rec_raw)
                stack.append((child, group_names + (name,), rec))
            elif child.tag == "Entry":
                if len(out) >= max_entries:
                    truncated = True
                    break
                strings = {}
                for st in child.findall("String"):
                    k = st.findtext("Key")
                    if k and len(strings) < 64:
                        v = st.findtext("Value")
                        strings[k] = v if isinstance(v, str) else ""
                title_raw = strings.get("Title", "")
                title = title_raw.replace("\n", " ").replace("\r", " ")[:128] or "(untitled)"
                username = _clean_field(strings.get("UserName"), 8192)
                password = _clean_field(strings.get("Password"), 16384)
                url = _clean_field(strings.get("URL"), 8192)
                notes = _clean_field(strings.get("Notes"), 65536)
                custom = {}
                for k, v in strings.items():
                    if k not in _RESERVED_FIELDS and v and len(custom) < 32:
                        k_clean = k.replace("\n", " ").replace("\r", " ")[:128]
                        v_clean = v[:8192]
                        budget -= len(v_clean) + len(k_clean)
                        if budget <= 0:
                            truncated = True
                            break
                        custom[k_clean] = v_clean
                budget -= (len(notes or "") + len(password or "") + len(username or "") + len(url or ""))
                if budget <= 0:
                    truncated = True
                ep = "/".join((*group_names, title))[:1024]
                out.append({
                    "title": title, "username": username, "password": password,
                    "url": url, "notes": notes if budget > 0 else None,
                    "custom": custom, "entry_path": ep,
                    "recycle_bin": bool(in_recycle), "expired": expired(child),
                })
        if truncated:
            break
    return out, truncated


def _bounded_decompress(data: bytes, wbits: int, max_output: int) -> bytes:
    import zlib
    d = zlib.decompressobj(wbits)
    chunks, total = [], 0
    for pos in range(0, len(data), 262144):
        chunk = d.decompress(data[pos:pos + 262144], max(1, max_output + 1 - total))
        chunks.append(chunk)
        total += len(chunk)
        if total > max_output or d.unconsumed_tail:
            raise _LimitExceeded("decompressed payload exceeds limit")
    if not d.eof:
        raise zlib.error("incomplete compressed stream")
    tail = d.flush(max(1, max_output + 1 - total))
    total += len(tail)
    if total > max_output:
        raise _LimitExceeded("decompressed payload exceeds limit")
    chunks.append(tail)
    return b"".join(chunks)


def _xml_parser():
    from lxml import etree
    return etree.XMLParser(remove_blank_text=True, resolve_entities=False,
                           no_network=True, huge_tree=False)


def _is_limit_error(exc) -> bool:
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, (_LimitExceeded, MemoryError)):
            return True
        seen.add(id(exc))
        exc = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)
    return False


def _worker_main() -> None:
    import io as _io
    import pickle as _pickle
    import zlib as _zlib
    try:
        raw_payload = sys.stdin.buffer.read()
        db_bytes, attempts, max_entries, mem_mb, max_xml_bytes = _pickle.loads(raw_payload)
        try:
            import resource
            # macOS rejects RLIMIT_AS/DATA lowering; Linux honours it. Bounded streaming
            # decompression below protects all platforms regardless of RLIMIT support.
            if sys.platform.startswith("linux") and hasattr(resource, "RLIMIT_AS"):
                _, hard = resource.getrlimit(resource.RLIMIT_AS)
                cap = mem_mb * 1024 * 1024
                if hard != resource.RLIM_INFINITY:
                    cap = min(cap, hard)
                resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
        except Exception:
            pass

        def bounded_zlib_decompress(data, wbits=_zlib.MAX_WBITS, bufsize=262144):
            return _bounded_decompress(data, wbits, max_xml_bytes)

        _zlib.decompress = bounded_zlib_decompress
        import lxml.etree as _let
        orig_parse = _let.parse

        def safe_parse(source, parser=None, *args, **kwargs):
            raw = source.read() if hasattr(source, "read") else source
            if not isinstance(raw, (bytes, bytearray)):
                raise TypeError("expected bytes XML source")
            if len(raw) > max_xml_bytes:
                raise _LimitExceeded("XML payload exceeds limit")
            return orig_parse(_io.BytesIO(raw), _xml_parser(), *args, **kwargs)

        _let.parse = safe_parse
        from pykeepass import PyKeePass

        result = {"status": "locked", "attempts_used": 0}
        for i, (pw, key) in enumerate(attempts):
            result["attempts_used"] = i + 1
            try:
                kp = PyKeePass(
                    _io.BytesIO(db_bytes), password=pw,
                    keyfile=_io.BytesIO(key) if key is not None else None,
                )
            except Exception as e:
                if _is_limit_error(e):
                    result.update(status="skipped", reason="decompressed database exceeds size limit")
                    break
                continue
            try:
                entries, truncated = _extract_entries(kp, max_entries)
                result.update(status="unlocked", entries=entries,
                              attempt_index=i, truncated=truncated)
            except MemoryError:
                result.update(status="error", reason="memory limit exceeded while reading entries")
            except Exception as e:
                result.update(status="error", reason=f"cannot parse decrypted entries ({type(e).__name__})")
            break
    except Exception as e:
        result = {"status": "error", "reason": f"worker error ({type(e).__name__})"}
    sys.stdout.buffer.write(_pickle.dumps(result))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    _worker_main()
