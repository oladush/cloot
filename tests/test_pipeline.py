import re
import unittest

from cloot.pipeline import Scanner, _clean_username, _is_placeholder


class FakeDetector:
    threshold = 0.5

    def scan(self, text, threshold=None):
        out = []
        for m in re.finditer(r"[A-Za-z0-9_@#+!$:=/.-]{6,}", text):
            v = m.group()
            out.append({"start": m.start(), "end": m.end(), "value": v,
                        "score": 0.9, "type": "password"})
        return out

    def classify(self, strings, context=None):
        return [{"value": s, "score": 0.9, "type": "password"} for s in strings]


class FakeAnalyzer:
    def __init__(self, entries):
        self.entries = entries

    def analyze(self, fragment, hints=()):
        return self.entries


def one_finding(text, analyzer=None):
    scanner = Scanner(FakeDetector(), analyzer, db_unlock=False)
    parsed = [f for f in scanner.scan_text(text, "sample.txt")
              if f.record_type == "credential" and (analyzer is not None or f.source != "cnn")]
    assert len(parsed) == 1, parsed
    return parsed[0]


class DeterministicParserTests(unittest.TestCase):
    def test_kv_connection_string(self):
        f = one_finding('    "Default": "Host=10.8.0.15;Port=5432;Database=crm;Username=crm_svc;Password=CrM_Svc_2026!"')
        self.assertEqual((f.username, f.secret, f.destination, f.source),
                         ("crm_svc", "CrM_Svc_2026!", "10.8.0.15", "connstr"))

    def test_kv_connection_string_quoted_password(self):
        f = one_finding('connectionString="Server=sql01.corp.local;User Id=portal_app;Password=Port@l_App#2026;"')
        self.assertEqual((f.username, f.secret, f.destination),
                         ("portal_app", "Port@l_App#2026", "sql01.corp.local"))

    def test_kv_placeholder_ignored(self):
        findings = Scanner(FakeDetector(), db_unlock=False).scan_text(
            "Host=db.local;Username=app;Password=POSTGRES_PASSWORD;")
        self.assertFalse(any(f.source == "connstr" or f.secret == "POSTGRES_PASSWORD" for f in findings))

    def test_mysql_glued_password(self):
        f = one_finding('mysql -h db-analytics.internal -u etl_loader -petl!L0ader#9 analytics')
        self.assertEqual((f.username, f.secret, f.destination),
                         ("etl_loader", "etl!L0ader#9", "db-analytics.internal"))

    def test_docker_login(self):
        f = one_finding("REGISTRY_CMD=docker login registry.example.com -u deploy_bot -p D3pl0y_Bot$99")
        self.assertEqual((f.username, f.secret, f.destination),
                         ("deploy_bot", "D3pl0y_Bot$99", "registry.example.com"))

    def test_mount_cifs(self):
        f = one_finding("mount -t cifs //fs01.corp.local/shared /mnt/shared -o username=fs_backup,password=Fs#Backup_31")
        self.assertEqual((f.username, f.secret, f.destination),
                         ("fs_backup", "Fs#Backup_31", "fs01.corp.local"))

    def test_curl_basic_auth(self):
        f = one_finding("curl -sk -u admin:P@n3l_Admin! https://10.0.55.3:9443/api/status")
        self.assertEqual((f.username, f.secret, f.destination),
                         ("admin", "P@n3l_Admin!", "https://10.0.55.3:9443/api/status"))

    def test_sshpass_replaces_login_only_duplicate(self):
        f = one_finding("sshpass -p Sup3r!Pass ssh admin@10.0.0.5 uptime")
        self.assertEqual((f.username, f.secret, f.destination),
                         ("admin", "Sup3r!Pass", "10.0.0.5"))

    def test_redis_cli(self):
        f = one_finding("redis-cli -h cache.local -a Redis!Pass42 ping")
        self.assertEqual((f.username, f.secret, f.destination),
                         (None, "Redis!Pass42", "cache.local"))

    def test_jdbc_url_keeps_prefix_and_strips_userinfo(self):
        f = one_finding("jdbc:mysql://reporting_rw:R3p0rting!RW_26@10.40.8.19:3306/reports?useSSL=false")
        self.assertEqual((f.username, f.secret, f.destination),
                         ("reporting_rw", "R3p0rting!RW_26", "jdbc:mysql://10.40.8.19:3306/reports?useSSL=false"))

    def test_protocol_relative_placeholder_url_not_extracted(self):
        from cloot.candidates import extract
        self.assertEqual(extract("//user:password@localhost/dbname"), [])

    def test_placeholder_suffix(self):
        self.assertTrue(_is_placeholder("POSTGRES_PASSWORD"))
        self.assertTrue(_is_placeholder("${DB_PASS}"))
        self.assertFalse(_is_placeholder("Db_Pass_2026!"))

    def test_net_user_add(self):
        f = one_finding("net user /domain test_da_user testdapass2124 /add")
        self.assertEqual((f.username, f.secret, f.source),
                         ("test_da_user", "testdapass2124", "cli"))

    def test_net_use_share(self):
        f = one_finding(r"net use \\10.0.0.12\C$ /user:DOMAIN\alice S3cret!Pass /persistent:yes")
        self.assertEqual((f.username, f.secret, f.destination),
                         (r"DOMAIN\alice", "S3cret!Pass", "10.0.0.12"))

    def test_pem_private_key_kept_verbatim_with_llm(self):
        pem = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
               "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
               "QyNTUxOQAAACD7v8x9m2pQ4rT6yU8iO0pA2sD4fG6hJ8kL0zX2cV4bN6m\n"
               "-----END OPENSSH PRIVATE KEY-----")
        analyzer = FakeAnalyzer([{"username": "root", "secret": "Sw1tch#Core_7", "kind": "password",
                                  "destination": "10.77.0.5", "description": "hallucinated"}])
        f = one_finding(pem, analyzer)
        self.assertEqual((f.secret, f.kind, f.source), (pem, "private_key", "pem"))

    def test_slack_webhook(self):
        f = one_finding("SLACK_URL=https://hooks.slack.com/services/T12345678/B12345678/abcdefghijklmnopqrstuvwxyz12")
        self.assertEqual((f.kind, f.destination),
                         ("token", "hooks.slack.com"))

    def test_empty_file_is_not_kdbx(self):
        import os
        import tempfile
        from cloot.kdbx import probe_kdbx
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            path = tf.name
        try:
            self.assertIsNone(probe_kdbx(path))
            self.assertFalse(os.path.exists(path + ".lock"))
        finally:
            os.unlink(path)


class PostprocessTests(unittest.TestCase):
    def test_dotted_login_kept_but_host_dropped(self):
        self.assertEqual(_clean_username("n.sokolova", "Pw123!", ""), "n.sokolova")
        self.assertIsNone(_clean_username("db-replica.corp.local", "Pw123!", ""))
        self.assertIsNone(_clean_username("Pw123!", "Pw123!", ""))

    def test_wifi_ssid_overrides_distant_host(self):
        text = ("Wi-Fi на втором этаже называется CorpGuest_2F, пароль общий:\n"
                "Guest_2Floor!26 — там без логина.\n\n"
                "HR-портал: https://hr.corp.example.com — пароль придёт отдельным письмом.")
        analyzer = FakeAnalyzer([{"username": "Guest_2Floor!26", "secret": "Guest_2Floor!26",
                                  "kind": "password", "destination": "hr.corp.example.com",
                                  "description": "wifi password"}])
        f = one_finding(text, analyzer)
        self.assertEqual((f.username, f.destination), (None, "CorpGuest_2F"))

    def test_sentry_dsn_without_password_dropped(self):
        dsn = "https://8f2a7c1e3b484d1a@o123.ingest.sentry.io/456"
        analyzer = FakeAnalyzer([{"username": "service", "secret": dsn, "kind": "password",
                                  "destination": dsn, "description": "sentry dsn"}])
        self.assertEqual(Scanner(FakeDetector(), analyzer, db_unlock=False).scan_text(
            f'SentryDsn = "{dsn}"'), [])


if __name__ == "__main__":
    unittest.main()
