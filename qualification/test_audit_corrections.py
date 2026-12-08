"""Regression oracles for the audit findings; no production systems involved."""
import hashlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_report
import coverage_gate
from evidence import collector, integrity, limits
from evidence.verify_ci import verify_download
import test_transport


class AuditCorrections(unittest.TestCase):
    def fixture(self):
        f = test_transport.TransportTests('test_producer_separate_verifier')
        f.setUp()
        self.addCleanup(f.doCleanups)
        return f

    def test_exact_report_oracle(self):
        f = self.fixture()
        out = f.producer()
        result = verify_download(f.repo, out, f.env)
        self.assertEqual(result['native_cases'], 131)
        self.assertEqual(result['native_suites'], 6)
        self.assertEqual(result['symlinks'], 14)
        self.assertEqual(result['context'], f.context)
        self.assertEqual(result['release'], 'NOT_QUALIFIED')
        self.assertEqual(result['integrity'], 'PASS')
        archive = out/'evidence.tar.gz'
        self.assertEqual(result['archive_bytes'], archive.stat().st_size)
        self.assertEqual(result['archive_sha256'], hashlib.sha256(archive.read_bytes()).hexdigest())
        expected = {stage:sum(p.is_file() and not p.is_symlink() for p in (f.root/stage).rglob('*'))
                    for stage in ('stage-native','stage-client')}
        self.assertEqual(result['stage_files'], expected)
        manifest = json.loads((out/'manifest.json').read_text())
        self.assertEqual(result['files'],sum(m['type']=='file' for m in manifest['items'].values()))
        self.assertEqual(result, json.loads((out/'verification.json').read_text()))

    def test_budget_boundaries(self):
        for entries, size in ((2, 100), (100, 2)):
            with patch.object(limits,'MAX_ENTRIES',entries), patch.object(limits,'MAX_BYTES',size):
                b=limits.Budget()
                b.add(1); b.add(1)
                with self.assertRaisesRegex(ValueError,'budget'):
                    b.add(1)

    def test_inventory_rejects_before_hashing(self):
        f=self.fixture()
        with patch.object(limits,'MAX_BYTES',1), patch.object(integrity,'fingerprint') as digest:
            with self.assertRaisesRegex(ValueError,'budget'):
                integrity.inventory(f.root, integrity.LINK_ROOTS)
            digest.assert_not_called()

    def test_collector_rejects_before_copying(self):
        f=self.fixture()
        metadata={n:(f.root/'evidence'/n).read_text() for n in ('os-release.txt','uname.txt','architecture.txt','debian-packages.txt')}
        for max_bytes,max_entries in ((1,50000),(2*1024**3,1)):
            with patch.object(limits,'MAX_BYTES',max_bytes), patch.object(limits,'MAX_ENTRIES',max_entries), \
                 patch.object(collector.shutil,'copytree') as copytree, patch.object(collector.shutil,'copy2') as copy2:
                dest=f.parent/'preflight'
                with self.assertRaisesRegex(ValueError,'budget'):
                    collector.collect(f.root,dest,f.context,metadata)
                copytree.assert_not_called(); copy2.assert_not_called()
                self.assertFalse(dest.exists())
        with patch.object(collector,'MAX_TEXT_BYTES',1),patch.object(collector.shutil,'copytree') as copytree:
            with self.assertRaisesRegex(ValueError,'Oversized environment metadata'):
                collector.collect(f.root,f.parent/'preflight',f.context,metadata)
            copytree.assert_not_called()

    def test_metadata_size_bound(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data'; p.write_bytes(b'1234')
            self.assertEqual(limits.read_text(p,4),'1234')
            with self.assertRaisesRegex(ValueError,'oversized'):
                limits.read_text(p,3)
            with self.assertRaisesRegex(ValueError,'Invalid'):
                limits.read_text(Path(d),100)
            # Simulate growth after the metadata stat in a controlled local fixture.
            with patch.object(Path,'open',return_value=io.BytesIO(b'12345')):
                with self.assertRaisesRegex(ValueError,'Oversized'):
                    limits.read_text(p,4)
            with patch.object(integrity,'MAX_JSON_BYTES',3):
                with self.assertRaisesRegex(ValueError,'oversized'):
                    integrity.load(p)

    def test_streaming_l1_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/'file'; p.write_bytes(b'a'*1048577)
            with patch.object(Path,'read_bytes',side_effect=AssertionError('whole-file read')):
                result=build_report.evidence(p,root)
            self.assertEqual(result,{'path':'file','bytes':1048577,'sha256':hashlib.sha256(b'a'*1048577).hexdigest()})
            with patch.object(build_report,'MAX_BYTES',1048576):
                with self.assertRaisesRegex(ValueError,'oversized'):
                    build_report.evidence(p,root)

    def test_exact_coverage_gate(self):
        files={'qualification/build_report.py','qualification/coverage_gate.py'}
        files.update('qualification/evidence/'+p.name for p in (Path(coverage_gate.__file__).parent/'evidence').glob('*.py'))
        report={'meta':{'branch_coverage':True},'files':{p:{'summary':{'missing_lines':0,'missing_branches':0,'excluded_lines':0}} for p in files}}
        coverage_gate.check(report)
        for key in ('missing_lines','missing_branches','excluded_lines'):
            summary=report['files']['qualification/build_report.py']['summary']; summary[key]=1
            with self.assertRaisesRegex(ValueError,'Incomplete coverage'):
                coverage_gate.check(report)
            summary[key]=0
        report['meta']['branch_coverage']=False
        with self.assertRaisesRegex(ValueError,'scope'):
            coverage_gate.check(report)
        report['meta']['branch_coverage']=True
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'coverage.json'; p.write_text(json.dumps(report))
            with patch.object(sys,'argv',['coverage_gate.py',str(p)]):
                runpy.run_path(coverage_gate.__file__,run_name='__main__')
        report['files'].pop('qualification/build_report.py')
        with self.assertRaisesRegex(ValueError,'scope'):
            coverage_gate.check(report)
