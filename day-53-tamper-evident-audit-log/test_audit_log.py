import json
import tempfile
import unittest
from pathlib import Path

from audit_log import GENESIS, AuditLog, verify_file, verify_lines


class TestAuditLog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"
        log = AuditLog(self.path)
        log.append("2026-12-31T09:00:00+05:00", "operator-7",
                   "valve.open", "allowed", {"valve": "V-201"})
        log.append("2026-12-31T09:01:00+05:00", "agent-3",
                   "tool.call", "denied", {"tool": "shell"})
        log.append("2026-12-31T09:02:00+05:00", "operator-7",
                   "valve.close", "allowed", {"valve": "V-201"})
        self.head = log.head_hash

    def tearDown(self):
        self.tmp.cleanup()

    def lines(self):
        return self.path.read_text(encoding="utf-8").splitlines()

    def test_clean_log_verifies(self):
        result = verify_file(self.path)
        self.assertTrue(result.ok)
        self.assertEqual(result.entries, 3)
        self.assertEqual(result.head_hash, self.head)

    def test_genesis_and_sequence(self):
        first = json.loads(self.lines()[0])
        self.assertEqual(first["prev"], GENESIS)
        self.assertEqual(first["seq"], 1)

    def test_edited_entry_detected(self):
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["outcome"] = "allowed"  # rewrite a denial as an approval
        lines[1] = json.dumps(entry, sort_keys=True)
        result = verify_lines(lines)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "hash_mismatch")
        self.assertEqual(result.first_bad_seq, 2)

    def test_deleted_entry_detected(self):
        lines = self.lines()
        del lines[1]
        result = verify_lines(lines)
        self.assertFalse(result.ok)

    def test_reordered_entries_detected(self):
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        result = verify_lines(lines)
        self.assertFalse(result.ok)

    def test_truncation_caught_by_anchor(self):
        lines = self.lines()[:2]
        self.assertTrue(verify_lines(lines).ok)  # chain alone is happy
        result = verify_lines(lines, expected_head=self.head,
                              expected_count=3)
        self.assertFalse(result.ok)

    def test_full_rewrite_caught_by_anchor(self):
        other = Path(self.tmp.name) / "forged.jsonl"
        forged = AuditLog(other)
        forged.append("2026-12-31T09:00:00+05:00", "operator-7",
                      "valve.open", "allowed", {"valve": "V-201"})
        forged.append("2026-12-31T09:01:00+05:00", "agent-3",
                      "tool.call", "allowed", {"tool": "shell"})
        forged.append("2026-12-31T09:02:00+05:00", "operator-7",
                      "valve.close", "allowed", {"valve": "V-201"})
        self.assertTrue(verify_file(other).ok)  # internally consistent
        result = verify_file(other, expected_head=self.head)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "head_anchor_mismatch")

    def test_writer_refuses_to_extend_broken_log(self):
        lines = self.lines()
        entry = json.loads(lines[0])
        entry["actor"] = "mallory"
        lines[0] = json.dumps(entry, sort_keys=True)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            AuditLog(self.path)

    def test_writer_resumes_existing_log(self):
        log = AuditLog(self.path)
        entry = log.append("2026-12-31T09:03:00+05:00", "operator-7",
                           "shift.handover", "allowed")
        self.assertEqual(entry["seq"], 4)
        self.assertEqual(entry["prev"], self.head)
        self.assertTrue(verify_file(self.path).ok)

    def test_timestamp_regression_refused(self):
        log = AuditLog(self.path)
        with self.assertRaises(ValueError):
            log.append("2026-12-31T08:00:00+05:00", "a", "b", "allowed")

    def test_credential_shaped_details_refused(self):
        log = AuditLog(self.path)
        with self.assertRaises(ValueError):
            log.append("2026-12-31T09:03:00+05:00", "a", "b", "allowed",
                       {"api_key": "should-never-be-logged"})

    def test_non_serialisable_details_refused(self):
        log = AuditLog(self.path)
        with self.assertRaises(ValueError):
            log.append("2026-12-31T09:03:00+05:00", "a", "b", "allowed",
                       {"handle": object()})

    def test_empty_and_missing_log(self):
        missing = Path(self.tmp.name) / "nope.jsonl"
        result = verify_file(missing)
        self.assertTrue(result.ok)
        self.assertEqual(result.head_hash, GENESIS)

    def test_invalid_json_detected(self):
        result = verify_lines(['{"seq": 1, broken'])
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "invalid_json")


if __name__ == "__main__":
    unittest.main()
