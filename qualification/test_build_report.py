import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_report import ALL, evaluate, evidence, native_tests, report, source_identity

class QualificationTests(unittest.TestCase):
    def test_gate_requires_evidence(self):
        self.assertEqual(evaluate({"QUAL-001": {"status": "PASS"}}, ["QUAL-001"]), "NOT_QUALIFIED")

    def test_gate_pass(self):
        self.assertEqual(evaluate({"QUAL-001": {"status": "PASS", "evidence": ["x"]}},
                                  ["QUAL-001"]), "PASS")

    def test_pending_and_failed_block(self):
        for status in ("FAIL", "PENDING", "SKIP"):
            self.assertEqual(evaluate({"QUAL-001": {"status": status, "evidence": ["x"]}},
                                      ["QUAL-001"]), "NOT_QUALIFIED")

    def test_invalid_policy(self):
        for keys in ([], ["QUAL-999"], ["QUAL-001", "QUAL-001"]):
            with self.assertRaises(ValueError):
                evaluate({}, keys)

    def test_hash_and_empty(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            file = root / "log"
            file.write_bytes(b"abc")
            self.assertEqual(evidence(file, root)["sha256"],
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            file.write_bytes(b"")
            with self.assertRaises(ValueError):
                evidence(file, root)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "log").write_text("ok")
            (root / "link").symlink_to(root / "log")
            with self.assertRaises(ValueError):
                evidence(root / "link", root)

    def test_native_tests(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "sources/server").mkdir(parents=True)
            (root / "evidence").mkdir()
            (root / "evidence/make-check.log").write_text("make check")
            suite = root / "sources/server/test.trs"
            suite.with_suffix(".log").write_text("ok 1")
            suite.write_text(":test-result: PASS\n:global-test-result: PASS\n")
            self.assertEqual(native_tests(root)["cases"], 1)
            suite.write_text(":test-result: FAIL\n:global-test-result: FAIL\n")
            with self.assertRaises(ValueError):
                native_tests(root)
            suite.unlink()
            with self.assertRaises(ValueError):
                native_tests(root)

    def test_missing_evidence_never_qualifies(self):
        with tempfile.TemporaryDirectory() as d:
            result = report(Path(d))
            self.assertEqual(result["status"], "NOT_QUALIFIED")
            self.assertEqual(result["release_status"], "NOT_QUALIFIED")
            self.assertEqual(set(result["results"]), set(ALL))

    def test_l1_never_grants_release(self):
        proof = {"evidence": [{"path": "example", "sha256": "example"}]}
        with patch("build_report.source_identity", return_value=proof), \
             patch("build_report.build_validation", return_value=proof), \
             patch("build_report.native_tests", return_value=proof):
            result = report(Path("."))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["release_status"], "NOT_QUALIFIED")
        self.assertEqual(result["results"]["QUAL-014"]["status"], "PENDING")

if __name__ == "__main__":
    unittest.main()
