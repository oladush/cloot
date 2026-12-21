import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import struct
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from cloot import cli
from cloot.kdbx import (Attempt, KdfLimits, load_keyfile, normalize_keyfile,
                        open_kdbx, probe_kdbx)
from cloot.pipeline import Scanner

HAS_KEEPASS = importlib.util.find_spec("pykeepass") is not None


class FakeDetector:
    threshold = 0.5

    def __init__(self, *args, **kwargs):
        pass

    def scan(self, text, threshold=None):
        out = []
        for m in re.finditer(r"[A-Za-z0-9_@#+!$-]{8,}", text):
            v = m.group()
            if v.lower() in ("password", "username"):
                continue
            out.append({"start": m.start(), "end": m.end(), "value": v,
                        "score": 0.8, "type": "password"})
        return out

    def classify(self, strings, context=None):
        return [{"value": s, "score": 0.8, "type": "password"} for s in strings]


class FakeAnalyzer:
    def __init__(self, db_passwords=None):
        self.db_passwords = list(db_passwords or [])
        self.db_calls = []

    def analyze_db_context(self, fragment):
        self.db_calls.append(fragment)
        return list(self.db_passwords)

    def analyze(self, fragment, hints=()):
        out = []
        for m in re.finditer(r"(?:NoteSecret|CustomSecret)![A-Za-z0-9]+", fragment):
            out.append({"username": "note_user" if "note_user" in fragment else None,
                        "secret": m.group(), "kind": "password",
                        "destination": "notes.local" if "notes.local" in fragment else None,
                        "description": "secret in notes"})
        return out


def xml_keyfile_v2(key32: bytes) -> bytes:
    digest = hashlib.sha256(key32).digest()[:4].hex()
    return (b'<?xml version="1.0" encoding="utf-8"?>'
            b'<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="'
            + digest.encode() + b'">' + key32.hex().encode()
            + b'</Data></Key></KeyFile>')


def make_k3(path, password, entry_password="K3Inner!42", rounds=6000):
    from construct import Container
    from pykeepass import PyKeePass
    from pykeepass.kdbx_parsing.kdbx import KDBX
    from pykeepass.pykeepass import create_database

    tmp = path + ".tmp4"
    kp = create_database(tmp, password="tmp")
    g = kp.add_group(kp.root_group, "Legacy")
    kp.add_entry(g, "Legacy SSH", "legacy_user", entry_password, url="ssh://10.9.9.9")
    kp.save()
    kp = PyKeePass(tmp, password="tmp")
    os.unlink(tmp)
    ssb = b"S" * 32
    dh = Container(
        cipher_id=Container(id="cipher_id", data="aes256"),
        compression_flags=Container(id="compression_flags", data=Container(compression=True)),
        master_seed=Container(id="master_seed", data=b"M" * 32),
        transform_seed=Container(id="transform_seed", data=b"T" * 32),
        transform_rounds=Container(id="transform_rounds", data=rounds),
        encryption_iv=Container(id="encryption_iv", data=b"I" * 16),
        protected_stream_key=Container(id="protected_stream_key", data=b"K" * 32),
        stream_start_bytes=Container(id="stream_start_bytes", data=ssb),
        protected_stream_id=Container(id="protected_stream_id", data="chacha20"),
        end=Container(id="end", data=b"\r\n\r\n"),
    )
    obj = Container(
        header=Container(value=Container(sig1=b"\x03\xd9\xa2\x9a", sig2=b"\x67\xfb\x4b\xb5",
                                         sig_check=True, minor_version=1, major_version=3,
                                         dynamic_header=dh)),
        body=Container(payload=Container(cred_check=ssb, xml=kp.tree)),
    )
    raw = KDBX.build(obj, password=password, keyfile=None, transformed_key=None, decrypt=True)
    with open(path, "wb") as f:
        f.write(raw)


@unittest.skipUnless(HAS_KEEPASS, "requires cloot[keepass] extra")
class KeePassFeatureTests(unittest.TestCase):
    def setUp(self):
        from pykeepass.pykeepass import create_database
        self.create_database = create_database
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def p(self, name):
        return os.path.join(self.d, name)

    def write_text(self, name, text):
        path = self.p(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def make_db(self, name, password=None, keyfile=None, entries=(), version=(4, 0)):
        path = self.p(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        kp = self.create_database(path, password=password, keyfile=keyfile)
        if version == (4, 1):
            kp.kdbx.header.value.minor_version = 1
        group = kp.add_group(kp.root_group, "Infra")
        for spec in entries:
            title, user, pwd, url, notes = spec[:5]
            custom = spec[5] if len(spec) > 5 else {}
            e = kp.add_entry(group, title, user, pwd, url=url, notes=notes)
            for k, v in custom.items():
                e.set_custom_property(k, v)
            if len(spec) > 6 and spec[6] == "expired":
                times = e._element.find("Times")
                times.find("Expires").text = "True"
                times.find("ExpiryTime").text = "2000-01-01T00:00:00Z"
        kp.save()
        return path

    def artifacts_by_file(self, findings):
        return {f.file: f for f in findings if f.record_type == "artifact"}

    def test_password_modes_renamed_and_magic_detection(self):
        key32 = b"K" * 32
        kf_v2 = self.p("keys/custom.keyx")
        os.makedirs(os.path.dirname(kf_v2), exist_ok=True)
        with open(kf_v2, "wb") as f:
            f.write(xml_keyfile_v2(key32))
        kf_raw = self.p("keys/raw.key")
        with open(kf_raw, "wb") as f:
            f.write(b"R" * 32)
        # XML v1 keyfile normalizes to its decoded 32-byte key.
        k1 = self.p("keys/v1.key")
        import base64
        with open(k1, "wb") as f:
            f.write(b'<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>'
                    + base64.b64encode(key32) + b'</Data></Key></KeyFile>')
        self.assertEqual(normalize_keyfile(xml_keyfile_v2(key32)), key32)
        self.assertEqual(load_keyfile(k1), key32)

        self.make_db("pw.kdbx", "PwMaster!1", entries=[("Web", "alice", "InnerWeb!11", "https://web.local", "")])
        self.make_db("keyonly.kdbx", None, keyfile=kf_raw, entries=[("K", "kbob", "InnerKey!22", "", "")])
        self.make_db("both.bin", "BothMaster!3", keyfile=kf_v2, entries=[("B", "uboth", "InnerBoth!33", "", "")])
        self.make_db("keyxmlv1.kdbx", None, keyfile=k1, entries=[("K1", "uk1", "InnerK1!44", "", "")])

        self.write_text("loot/notes.txt",
                        "Мастер от pw.kdbx: PwMaster!1\n"
                        "both.bin открывается парой BothMaster!3 и keys/custom.keyx\n"
                        "keyonly.kdbx использует keyfile keys/raw.key\n"
                        "keyxmlv1.kdbx использует keyfile keys/v1.key\n")
        sc = Scanner(FakeDetector(), analyzer=None, db_unlock_timeout=60)
        fs = sc.scan_paths([self.d])
        arts = self.artifacts_by_file(fs)
        for name in ("pw.kdbx", "keyonly.kdbx", "both.bin", "keyxmlv1.kdbx"):
            self.assertEqual(arts[self.p(name)].metadata["status"], "unlocked", name)
        secrets = {f.secret for f in fs}
        self.assertTrue({"InnerWeb!11", "InnerKey!22", "InnerBoth!33", "InnerK1!44"} <= secrets)
        for f in fs:
            if f.container and f.entry_path and f.metadata.get("origin_field") == "password":
                self.assertIsNone(f.line)
                self.assertTrue(f.verified)
        # Explicit manual keyfile is tried even when its name is unrelated to the DB.
        manual_fs = Scanner(FakeDetector(), db_keyfile=kf_raw, max_db_candidates=8).scan_paths([self.p("keyonly.kdbx")])
        self.assertTrue(any(f.secret == "InnerKey!22" for f in manual_fs))

    def test_kdbx3_kdbx41_legacy_and_multiple_neighbours(self):
        make_k3(self.p("three.kdbx"), "Master3!22")
        self.assertEqual(probe_kdbx(self.p("three.kdbx")).info["version"], [3, 1])
        self.make_db("four41.kdbx", "Master41!22", version=(4, 1))
        with open(self.p("old.kdb"), "wb") as f:
            f.write(b"\x03\xd9\xa2\x9a\x67\xfb\x4b\x65\x00\x00\x01\x00")
        self.make_db("neighbour_a.kdbx", "NeighbourA!1")
        self.make_db("neighbour_b.kdbx", "NeighbourB!2")
        self.write_text("notes.txt",
                        "three.kdbx password: Master3!22\n"
                        "four41.kdbx password: Master41!22\n"
                        "neighbour_a.kdbx password: NeighbourA!1\n"
                        "neighbour_b.kdbx password: NeighbourB!2\n")
        sc = Scanner(FakeDetector(), max_db_candidates=24, db_unlock_timeout=60)
        fs = sc.scan_paths([self.d])
        arts = self.artifacts_by_file(fs)
        for name in ("three.kdbx", "four41.kdbx", "neighbour_a.kdbx", "neighbour_b.kdbx"):
            self.assertEqual(arts[self.p(name)].metadata["status"], "unlocked", name)
            self.assertLessEqual(arts[self.p(name)].metadata["attempts"], 12)
        self.assertEqual(arts[self.p("old.kdb")].metadata["status"], "unsupported")
        self.assertEqual(arts[self.p("three.kdbx")].metadata["version"], [3, 1])

    def test_context_far_away_and_llm_filtering(self):
        self.make_db("sub/dir/vault.kdbx", "FarAwayMaster!9", entries=[("DB", "dbuser", "DbInner!1", "postgres://db:5432", "")])
        self.write_text("other/notes.md",
                        "Перенесли базу в sub/dir/vault.kdbx\nМастер-пароль для vault.kdbx: FarAwayMaster!9\n")
        analyzer = FakeAnalyzer(db_passwords=["HallucinatedNotInFile!", "FarAwayMaster!9"])
        with mock.patch("cloot.pipeline.open_kdbx", wraps=open_kdbx) as wrapped:
            fs = Scanner(FakeDetector(), analyzer=analyzer, db_unlock_timeout=60).scan_paths([self.d])
            attempts = wrapped.call_args.args[1]
        self.assertNotIn("HallucinatedNotInFile!", [a.password for a in attempts])
        self.assertEqual(attempts[0].password, "FarAwayMaster!9")
        self.assertEqual(self.artifacts_by_file(fs)[self.p("sub/dir/vault.kdbx")].metadata["status"], "unlocked")
        self.assertEqual(len(analyzer.db_calls), 1)

    def test_locked_never_reports_unverified_master_password_and_no_unlock_mode(self):
        p = self.make_db("locked.kdbx", "CorrectHorse!9", entries=[("Hidden", "u", "TopSecretInner!5", "", "")])
        self.write_text("note.txt", "locked.kdbx password = WrongCandidate!1")
        sc = Scanner(FakeDetector(), max_db_candidates=5)
        fs = sc.scan_paths([self.d])
        self.assertFalse(any(f.secret == "TopSecretInner!5" for f in fs))
        self.assertFalse(any(f.metadata and f.metadata.get("role") == "master_password" for f in fs))
        art = self.artifacts_by_file(fs)[p]
        self.assertEqual(art.metadata["status"], "locked")
        self.assertEqual(art.metadata["attempts"], 1)
        self.assertLessEqual(art.metadata["attempts"], 5)
        self.assertEqual(art.record_type, "artifact")

        analyzer = FakeAnalyzer(db_passwords=["WrongCandidate!1"])
        fs2 = Scanner(FakeDetector(), analyzer=analyzer, db_unlock=False).scan_paths([self.d])
        self.assertEqual(self.artifacts_by_file(fs2)[p].metadata["status"], "locked")
        self.assertEqual(analyzer.db_calls, [])
        self.assertFalse(any(f.container for f in fs2))

    def test_kdf_limits_checked_before_any_worker_and_legacy_kdb(self):
        make_k3(self.p("aes.kdbx"), "AesMaster!1", rounds=6000)
        # Patch an Argon2 'M' (memory) parameter in a KDBX4 file to an absurd value.
        p = self.make_db("huge_argon.kdbx", "HugeArgon!1")
        with open(p, "rb") as f:
            raw = bytearray(f.read())
        marker = b"\x05\x01\x00\x00\x00M\x08\x00\x00\x00"
        pos = raw.find(marker)
        self.assertGreater(pos, 0)
        raw[pos + len(marker):pos + len(marker) + 8] = struct.pack("<Q", 64 * 1024 * 1024 * 1024)
        with open(p, "wb") as f:
            f.write(raw)

        probe = probe_kdbx(p)
        self.assertFalse(probe.info["kdf_safe"])
        with mock.patch("cloot.pipeline.open_kdbx") as never:
            sc = Scanner(FakeDetector(), db_kdf_limits=KdfLimits(max_aes_rounds=1000))
            fs = sc.scan_paths([self.d])
            never.assert_not_called()
        arts = self.artifacts_by_file(fs)
        self.assertEqual(arts[p].metadata["status"], "skipped")
        self.assertEqual(arts[self.p("aes.kdbx")].metadata["status"], "skipped")

        # Truncated/corrupt header does not crash discovery or scanning.
        bad = self.p("broken.kdbx")
        with open(bad, "wb") as f:
            f.write(b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x00\x00\x04\x00\x0b\xff\xff")
        self.assertIsNotNone(probe_kdbx(bad))
        self.assertFalse(probe_kdbx(bad).info["kdf_safe"])
        fs2 = Scanner(FakeDetector()).scan_paths([bad])
        self.assertEqual(len(self.artifacts_by_file(fs2)), 1)

    def test_worker_timeout_and_manual_password_file(self):
        p = self.make_db("slow.kdbx", "SlowMaster!1")
        t = time.monotonic()
        res = open_kdbx(p, [Attempt("wrong")] * 20, timeout=0.05)
        self.assertEqual(res.status, "timeout")
        self.assertLess(time.monotonic() - t, 5.0)

        pw_file = self.write_text("master.txt", "SlowMaster!1\nignored second line\n")
        args = SimpleNamespace(
            model="unused", prefilter="", threshold=0.5, llm_model="unused",
            max_db_candidates=4, db_unlock_timeout=30.0, db_total_timeout=60.0,
            db_max_kdf_memory_mb=256, db_max_aes_rounds=100_000_000,
            db_unlock=False, db_password_file=pw_file, db_keyfile=None,
        )
        with mock.patch("cloot.detector.SecretDetector", FakeDetector):
            sc = cli._build_scanner(args, use_llm=False)
        # Explicit password file enables opening even with --no-db-unlock.
        self.assertTrue(sc.db_unlock)
        self.assertEqual(sc.db_password, "SlowMaster!1")
        fs = sc.scan_paths([p])
        self.assertEqual(self.artifacts_by_file(fs)[p].metadata["status"], "unlocked")

    def test_notes_custom_recycle_and_expired_flags_and_cli_json_mask(self):
        p = self.make_db(
            "rich.kdbx", "RichMaster!1",
            entries=[
                ("Mail", "mailuser", "RichInner!10", "https://mail.local",
                 "note_user / NoteSecret!ABC at notes.local", {"Custom API": "CustomSecret!XYZ"}),
                ("Recycle", "ru", "RecycledInner!11", "", "", {}, "expired"),
            ],
        )
        self.write_text("rich_context.txt", "Мастер-пароль rich.kdbx: RichMaster!1")
        from pykeepass import PyKeePass
        kp = PyKeePass(p, password="RichMaster!1")
        # Move second entry into KeePass recycle bin group and re-save.
        rec = kp._create_or_get_recyclebin_group()
        target = [e for e in kp.entries if e.title == "Recycle"][0]
        rec._element.append(target._element)
        kp.save()

        analyzer = FakeAnalyzer()
        fs = Scanner(FakeDetector(), analyzer=analyzer).scan_paths([self.d])
        art = self.artifacts_by_file(fs)[p]
        self.assertEqual(art.metadata["status"], "unlocked")
        inner = [f for f in fs if f.container == p]
        self.assertTrue(any(f.secret == "RichInner!10" for f in inner))
        note_hits = [f for f in inner if f.secret and f.secret.startswith("NoteSecret!")]
        self.assertTrue(note_hits)
        self.assertEqual(note_hits[0].container, p)
        self.assertIsNotNone(note_hits[0].entry_path)
        custom_hits = [f for f in inner if f.secret == "CustomSecret!XYZ"]
        self.assertTrue(custom_hits and custom_hits[0].metadata["origin_field"] == "custom:Custom API")
        recycled = [f for f in inner if f.secret == "RecycledInner!11"]
        self.assertTrue(recycled and recycled[0].metadata["recycle_bin"] and recycled[0].metadata["expired"])

        buf = io.StringIO()
        with mock.patch("cloot.cli._build_scanner", return_value=Scanner(FakeDetector(), analyzer=None)), \
                contextlib.redirect_stdout(buf):
            rc = cli.main(["scan", self.d, "--no-llm", "--json", "--mask", "-q"])
        self.assertEqual(rc, 1)
        rows = [json.loads(line) for line in buf.getvalue().splitlines()]
        self.assertTrue(any(r["record_type"] == "artifact" for r in rows))
        serialized = json.dumps(rows, ensure_ascii=False)
        self.assertNotIn("RichInner!10", serialized)
        self.assertTrue(all(r["secret"] is None or "*" in r["secret"] or len(r["secret"]) <= 3 for r in rows))

    def test_eval_supports_binary_ground_truth(self):
        from cloot.eval import evaluate
        p = self.make_db("vault.kdbx", "EvalMaster!7",
                         entries=[("DB", "dbu", "EvalInner!8", "https://db.eval", "")])
        self.write_text("note.txt", "vault.kdbx мастер-пароль: EvalMaster!7\n")
        with open(self.p("ground_truth.json"), "w", encoding="utf-8") as f:
            json.dump({"files": [{"file": "vault.kdbx", "expected": [
                {"username": None, "password": "EvalMaster!7", "destination": "vault.kdbx"},
                {"username": "dbu", "password": "EvalInner!8", "destination": "https://db.eval"},
            ]}]}, f)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = evaluate(Scanner(FakeDetector()), self.d, json_out=True)
        report = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["summary"]["found"], 2)
        self.assertEqual(report["summary"]["extra"], 0)

    def test_decompression_bomb_and_xml_entities_bounded(self):
        from lxml import etree
        from cloot.kdbx import _LimitExceeded, _xml_parser, _bounded_decompress
        import zlib

        with self.assertRaises(_LimitExceeded):
            _bounded_decompress(zlib.compress(b"A" * (4 * 1024 * 1024), 9), zlib.MAX_WBITS, 512 * 1024)
        # gzip wbits (used by KDBX) is bounded the same way.
        with self.assertRaises(_LimitExceeded):
            _bounded_decompress(zlib.compress(b"B" * (4 * 1024 * 1024), 9, zlib.MAX_WBITS | 16),
                                zlib.MAX_WBITS | 16, 512 * 1024)

        entity_xml = (b'<!DOCTYPE a [<!ENTITY x "BOMB">' +
                      b'<!ENTITY y "' + b'&x;' * 5000 + b'">]><a>&y;</a>')
        node = etree.fromstring(entity_xml, _xml_parser())
        self.assertLess(len(etree.tostring(node)), 100_000)

        # 8 MiB of repetitive Notes compress to a tiny encrypted DB; cap XML at 2 MiB.
        p = self.make_db("bomb.kdbx", "BombMaster!1")
        from pykeepass import PyKeePass
        kp = PyKeePass(p, password="BombMaster!1")
        e = kp.add_entry(kp.root_group, "Huge note", "u", "p")
        e.notes = "A" * (8 * 1024 * 1024)
        kp.save()
        self.assertLess(os.path.getsize(p), 1_000_000)
        res = open_kdbx(p, [Attempt("BombMaster!1")], timeout=60, max_xml_bytes=2 * 1024 * 1024)
        self.assertEqual(res.status, "skipped", res)
        self.assertIn("decompressed", res.reason)

    def test_config_precedence_and_bool_parsing(self):
        def ns():
            return SimpleNamespace(
                model=None, prefilter=None, llm_model=None, threshold=None,
                db_unlock=None, max_db_candidates=None, db_unlock_timeout=None,
                db_total_timeout=None, db_max_kdf_memory_mb=None, db_max_aes_rounds=None,
                db_password_file=None, db_keyfile=None,
            )
        with mock.patch.dict(os.environ, {"CLOOT_DB_UNLOCK": "0", "CLOOT_MAX_DB_CANDIDATES": "7"}, clear=False):
            a = cli._resolve_config(ns())
            self.assertFalse(a.db_unlock)
            self.assertEqual(a.max_db_candidates, 7)
        cfg = {"db_unlock": False, "max_db_candidates": 9}
        from cloot.config import pick_bool
        self.assertFalse(pick_bool(None, "CLOOT_TEST_MISSING_BOOL", cfg, "db_unlock", True))
        self.assertTrue(pick_bool(True, "CLOOT_TEST_MISSING_BOOL", cfg, "db_unlock", False))


if __name__ == "__main__":
    unittest.main()
