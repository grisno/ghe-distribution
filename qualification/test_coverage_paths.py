"""Functional regression for the qualification framework, including actual CLI paths.

Fixture repositories and build artifacts are synthetic; no Guacamole release is approved.
"""
import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_report as br
from evidence import collector, integrity, policy
import test_transport
import test_evidence

HERE = Path(__file__).resolve().parent


def run_cli(script, args, package=False, env=None):
    """Run the actual entrypoint under instrumentation, preserving CLI exit semantics."""
    output = io.StringIO()
    with patch.object(sys, 'argv', [str(script), *map(str, args)]), \
         patch.dict(os.environ, env or {}), contextlib.redirect_stdout(output):
        try:
            if package:
                # Avoid reusing an already imported CLI module when simulating -m.
                previous = sys.modules.pop(script, None)
                try:
                    runpy.run_module(script, run_name='__main__')
                finally:
                    if previous is not None:
                        sys.modules[script] = previous
            else:
                with patch.object(sys, 'path', [str(Path(script).parent), *sys.path]):
                    runpy.run_path(str(script), run_name='__main__')
        except SystemExit as exc:
            return exc.code, output.getvalue()
    raise AssertionError('CLI did not exit')


class L1FunctionalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.work = self.root / 'work'
        self.config = self.root / 'config'
        self.reference = {'version': '1.6.1', 'target': {'os': 'debian'}}
        for name in ('server', 'client'):
            path = self.work / 'sources' / name
            path.mkdir(parents=True)
            subprocess.run(['git', 'init', '-q', str(path)], check=True)
            (path / 'source.txt').write_text('reference\n')
            subprocess.run(['git', '-C', str(path), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(path), '-c', 'user.name=Fixture', '-c',
                            'user.email=fixture@example.invalid', 'commit', '-qm', 'reference'], check=True)
            self.reference[name] = {'repository': 'grisno/guacamole-' + name,
                                    'branch': 'ghe/staging/1.6.1',
                                    'commit': br.git(path, 'rev-parse', 'HEAD'),
                                    'tree': br.git(path, 'rev-parse', 'HEAD^{tree}')}
        self.write_manifest()
        test_evidence.write(self.config / 'baseline/1.6.1.json', self.reference)
        test_evidence.write(self.config / 'policies/controls.json', br.load(HERE / 'policies/controls.json'))
        for name in ('autoreconf.log', 'configure.log', 'make.log', 'make-install-stage.log', 'make-check.log'):
            test_evidence.write(self.work / 'evidence' / name, 'synthetic successful step\n')
        test_evidence.write(self.work / 'evidence/maven-client-build.log', '\x1b[32mBUILD SUCCESS\x1b[0m\n')
        for name in ('stage-native/usr/local/sbin/guacd', 'stage-client/guacamole.war'):
            test_evidence.write(self.work / name, 'synthetic build output\n')
        test_evidence.write(self.work / 'sources/server/test.trs', ':test-result: PASS\n:global-test-result: PASS\n')
        test_evidence.write(self.work / 'sources/server/test.log', 'test passed\n')

    def write_manifest(self):
        test_evidence.write(self.work / 'effective-manifest.json', self.reference)

    def test_real_git_identity_and_report(self):
        result = br.source_identity(self.work, self.reference)
        self.assertEqual(result['sources']['server'], self.reference['server'])
        self.assertEqual(result['sources']['client'], self.reference['client'])
        self.assertEqual(len(result['evidence']), 1)
        with patch.object(br, 'ROOT', self.config):
            report = br.report(self.work)
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual(report['release_status'], 'NOT_QUALIFIED')
        self.assertEqual(report['results']['QUAL-003']['cases'], 1)

    def test_mismatched_target_and_declared_commit(self):
        path = self.work / 'effective-manifest.json'
        original = path.read_bytes()
        for field in ('target', 'commit'):
            data = json.loads(original)
            if field == 'target': data['target']['os'] = 'other'
            else: data['server']['commit'] = 'f' * 40
            test_evidence.write(path, data)
            with self.assertRaisesRegex(ValueError, 'Target mismatch|manifest differs'):
                br.source_identity(self.work, self.reference)
        path.write_bytes(original)

    def test_actual_commit_tree_and_dirty_checkout(self):
        for field in ('commit', 'tree'):
            with self.subTest(field=field):
                original = self.reference['server'][field]
                self.reference['server'][field] = 'f' * 40
                self.write_manifest()
                with self.assertRaisesRegex(ValueError, f'checkout {field} mismatch'):
                    br.source_identity(self.work, self.reference)
                self.reference['server'][field] = original
                self.write_manifest()
        (self.work / 'sources/client/source.txt').write_text('changed\n')
        with self.assertRaisesRegex(ValueError, 'tracked files changed'):
            br.source_identity(self.work, self.reference)

    def test_build_evidence_success_and_failure(self):
        self.assertEqual(len(br.build_validation(self.work)['evidence']), 7)
        path = self.work / 'evidence/maven-client-build.log'
        path.write_text('BUILD FAILURE\n')
        with self.assertRaisesRegex(ValueError, 'success marker missing'):
            br.build_validation(self.work)
        path.unlink()
        with self.assertRaisesRegex(ValueError, 'Missing'):
            br.build_validation(self.work)

    def test_cli_success_failure_exclusive_output(self):
        output = self.root / 'result.json'
        args = ['build_report.py', '--work', str(self.work), '--out', str(output)]
        with patch.object(br, 'ROOT', self.config), patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(br.main(), 0)
            self.assertIn('QUAL-001: PASS', stdout.getvalue())
            self.assertEqual(json.loads(output.read_text())['status'], 'PASS')
            original = output.read_bytes()
            with self.assertRaises(FileExistsError): br.main()
            self.assertEqual(output.read_bytes(), original)
            output.unlink()
            (self.work / 'sources/client/source.txt').write_text('dirty')
            self.assertEqual(br.main(), 1)
            self.assertEqual(json.loads(output.read_text())['status'], 'NOT_QUALIFIED')
            self.assertIn('QUAL-001: FAIL', stdout.getvalue())
            self.assertIn('tracked files changed', stdout.getvalue())

    def test_policy_rejects_missing_controls_and_relaxed_profile(self):
        path = self.config / 'policies/controls.json'
        original = path.read_bytes()
        for change in ('catalog', 'scope'):
            with self.subTest(change=change):
                config = json.loads(original)
                if change == 'catalog': config['controls'].pop()
                else: config['profiles']['baseline_l1']['required'].pop()
                test_evidence.write(path, config)
                with patch.object(br, 'ROOT', self.config):
                    with self.assertRaisesRegex(ValueError, 'Invalid control catalog|Unexpected L1 scope'):
                        br.report(self.work)
        path.write_bytes(original)

    def test_native_test_nonpass_results(self):
        path = self.work / 'sources/server/test.trs'
        for result in ('FAIL', 'SKIP', 'ERROR', 'XFAIL', 'XPASS'):
            with self.subTest(result=result):
                path.write_text(f':test-result: {result}\n:global-test-result: {result}\n')
                with self.assertRaisesRegex(ValueError, 'Native test not PASS'):
                    br.native_tests(self.work)
        path.write_text(':global-test-result: PASS\n')
        with self.assertRaisesRegex(ValueError, 'Native test not PASS'):
            br.native_tests(self.work)

    def test_script_entrypoint_with_absent_evidence(self):
        out = self.root / 'missing.json'
        code, stdout = run_cli(HERE / 'build_report.py', ['--work', self.root / 'missing', '--out', out])
        self.assertEqual(code, 1)
        self.assertIn('NOT_QUALIFIED', stdout)
        self.assertEqual(json.loads(out.read_text())['results']['QUAL-001']['status'], 'FAIL')


class EvidenceCLIPaths(unittest.TestCase):
    def setUp(self):
        f = test_transport.TransportTests('test_producer_separate_verifier')
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f

    def test_integrity_entrypoints(self):
        f = self.f
        expected = f.parent / 'expected.json'
        test_evidence.write(expected, f.context)
        args = [f.root, f.manifest, '--expected-context', expected]
        code, output = run_cli(HERE / 'evidence/integrity.py', ['record', *args])
        self.assertEqual(code, 0, output)
        self.assertTrue(f.manifest.is_file())
        code, output = run_cli('qualification.evidence.integrity', ['verify', *args], package=True)
        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads(output)['release'], 'NOT_QUALIFIED')
        f.f.library.write_text('altered')
        code, output = run_cli(HERE / 'evidence/integrity.py', ['verify', *args])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)['integrity'], 'FAIL')

    def test_collector_and_verifier_entrypoints(self):
        f = self.f
        names = ('os-release.txt', 'uname.txt', 'architecture.txt', 'debian-packages.txt')
        metadata = {name: (f.root / 'evidence' / name).read_text() for name in names}
        for name in names: (f.root / 'evidence' / name).unlink()
        (f.root / 'run-context.json').unlink()
        # Execute collector with real filesystem and Git; only machine metadata is a fixture.
        out = f.parent / 'output'
        args = ['--repo', f.repo, '--work', f.root, '--out', out]
        with patch.object(sys, 'argv', ['collector', *map(str, args)]), patch.dict(os.environ, f.env), \
             patch.object(collector, 'environment', return_value=metadata), contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(collector.main(), 0, stdout.getvalue())
            self.assertEqual(json.loads(stdout.getvalue())['integrity'], 'PASS')
        # Exercise the actual verifier entrypoint with independent context and transport.
        verify_args = ['--repo', f.repo, '--source', out]
        code, output = run_cli('qualification.evidence.verify_ci', verify_args, package=True, env=f.env)
        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads(output)['integrity'], 'PASS')
        code, output = run_cli('qualification.evidence.verify_ci', verify_args, package=True, env={**f.env, 'GITHUB_RUN_ATTEMPT': '2'})
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)['integrity'], 'FAIL')
        code, output = run_cli('qualification.evidence.collector', args, package=True, env=f.env)
        self.assertEqual(code, 1)
        self.assertIn('Output already exists', output)

    def test_metadata_comments_and_uninstalled_packages(self):
        f = self.f
        path = f.root / 'evidence/os-release.txt'
        path.write_text('# metadata\n\n' + path.read_text())
        policy.metadata(f.root, f.context)
        real = collector.command
        def command(*args):
            if args[0] == 'dpkg-query':
                return 'ii \tgit\t1.0\nrc \told-package\t1.0\n'
            return real(*args)
        with patch.object(collector, 'command', side_effect=command):
            metadata = collector.environment()
        self.assertEqual(metadata['debian-packages.txt'], 'git\t1.0\n')

if __name__ == '__main__':
    unittest.main()
