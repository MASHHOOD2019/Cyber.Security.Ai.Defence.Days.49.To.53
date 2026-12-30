import tempfile
import unittest
from datetime import date
from pathlib import Path

from secret_scanner import (
    AllowlistEntry,
    fingerprint,
    format_findings,
    scan_paths,
    scan_text,
    shannon_entropy,
)

# Fake secrets are assembled at runtime so this test file itself never
# contains a literal credential-shaped string.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"[:16].replace("EXAMPLE", "ZZZZZZZ")
GH_TOKEN = "ghp" + "_" + "aB3dEf7HiJkLmNoPqRsTuVwXyZ0123456789AB"
STRIPE_KEY = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
SLACK_TOKEN = "xox" + "b-123456789012-abcdefghijkl"
GENERIC_SECRET = "X9$kQ2!mZ7#pL4&wR8"
CONN = "postgres" + "://svc_user:Sup3rS3cretPw@db.internal:5432/app"
PRIVATE_KEY = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"


class PatternTests(unittest.TestCase):
    def rules(self, text):
        return {f.rule for f in scan_text(text)}

    def test_provider_patterns_detected(self):
        self.assertIn("aws-access-key-id", self.rules(f"key = {AWS_KEY}"))
        self.assertIn("github-token", self.rules(f"token: {GH_TOKEN}"))
        self.assertIn("stripe-live-key", self.rules(STRIPE_KEY))
        self.assertIn("slack-token", self.rules(SLACK_TOKEN))
        self.assertIn("private-key-block", self.rules(PRIVATE_KEY))
        self.assertIn("jwt", self.rules(JWT))

    def test_connection_string_password_detected_and_redacted(self):
        findings = scan_text(CONN)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "connection-string-password")
        self.assertNotIn("Sup3rS3cretPw", format_findings(findings))

    def test_generic_high_entropy_assignment(self):
        findings = scan_text(f'api_key = "{GENERIC_SECRET}"')
        self.assertEqual([f.rule for f in findings],
                         ["generic-high-entropy-assignment"])

    def test_low_entropy_assignment_ignored(self):
        self.assertEqual(scan_text('password = "aaaaaaaaaaaaaa"'), [])
        self.assertEqual(scan_text('password = "correcthorsebatterystaple"'), [])

    def test_placeholders_ignored(self):
        for text in ('api_key = "your_api_key_here_123"',
                     'api_key = "example-key-1234567890"',
                     'token = "${API_TOKEN_VALUE}"',
                     'secret = "changeme-please-12345"'):
            self.assertEqual(scan_text(text), [], text)

    def test_env_lookup_not_flagged(self):
        self.assertEqual(scan_text('api_key = os.environ["API_KEY"]'), [])

    def test_clean_code_no_findings(self):
        code = "def add(a, b):\n    return a + b\n"
        self.assertEqual(scan_text(code), [])

    def test_line_numbers_and_dedupe(self):
        text = f"line one\nkey {AWS_KEY}\nagain {AWS_KEY}\n"
        findings = scan_text(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)

    def test_findings_sorted_critical_first(self):
        text = f"{JWT}\n{AWS_KEY}\n"
        findings = scan_text(text)
        self.assertEqual(findings[0].severity, "critical")

    def test_entropy_sanity(self):
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy(GENERIC_SECRET), 3.5)


class AllowlistTests(unittest.TestCase):
    def test_active_allowlist_suppresses(self):
        entry = AllowlistEntry(fingerprint(AWS_KEY), "test fixture",
                               date(2027, 1, 1))
        findings = scan_text(AWS_KEY, allowlist=(entry,),
                             today=date(2026, 12, 30))
        self.assertEqual(findings, [])

    def test_expired_allowlist_stops_suppressing(self):
        entry = AllowlistEntry(fingerprint(AWS_KEY), "old exception",
                               date(2026, 1, 1))
        findings = scan_text(AWS_KEY, allowlist=(entry,),
                             today=date(2026, 12, 30))
        self.assertEqual(len(findings), 1)


class ScanPathsTests(unittest.TestCase):
    def test_directory_scan_skips_binary_and_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f"KEY = '{AWS_KEY}'\n")
            (root / "clean.py").write_text("x = 1\n")
            (root / "blob.bin").write_bytes(b"\x00\x01" + AWS_KEY.encode())
            git = root / ".git"
            git.mkdir()
            (git / "config").write_text(AWS_KEY)
            findings = scan_paths([root])
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].path.endswith("app.py"))


if __name__ == "__main__":
    unittest.main()
