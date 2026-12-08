import contextlib
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

from evidence import policy, verify_ci
import test_transport


class CICoverageRuntimeTests(unittest.TestCase):
    def fixture(self):
        fixture = test_transport.TransportTests('test_producer_separate_verifier')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        return fixture

    def test_verify_ci_main_success_and_failure(self):
        fixture = self.fixture()
        output = fixture.producer()
        argv = ['verify_ci.py', '--repo', str(fixture.repo), '--source', str(output)]
        with patch.object(sys, 'argv', argv), patch.dict(os.environ, fixture.env, clear=True), \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(verify_ci.main(), 0)
            self.assertEqual(json.loads(stdout.getvalue())['integrity'], 'PASS')
        with patch.object(sys, 'argv', argv), \
             patch.dict(os.environ, {**fixture.env, 'GITHUB_RUN_ATTEMPT': '2'}, clear=True), \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(verify_ci.main(), 1)
            self.assertEqual(json.loads(stdout.getvalue())['integrity'], 'FAIL')

    def test_foreign_architecture_package_is_ignored(self):
        fixture = self.fixture()
        packages = fixture.root / 'evidence/debian-packages.txt'
        packages.write_text(packages.read_text() + 'foreign-only:arm64\t1.0\n')
        self.assertGreater(policy.metadata(fixture.root, fixture.context), 0)


if __name__ == '__main__':
    unittest.main()
