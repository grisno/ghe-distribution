"""Regression tests for previously unexecuted framework paths.

External builds are isolated at the subprocess boundary in orchestration tests;
these tests do not attest a Guacamole build or laboratory qualification.
"""
import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
import runpy
from qualification import coverage_gate
from pathlib import Path
from unittest.mock import patch, call

from qualification.comparison import analyze, gate, java_api, lab_evidence as lab, probe, runner, sealed
from qualification.evidence.integrity import inventory
from test_comparison_pipeline import ROOT, campaign
import test_comparison_pipeline as pipeline_fixtures
from test_lab_evidence import write as write_json
import test_lab_evidence as lab_fixtures


class CliTests(unittest.TestCase):
    def test_exact_full_scope_rejects_missing_excluded_and_partial(self):
        expected={'qualification/build_report.py','qualification/coverage_gate.py'}
        for folder in ('evidence','comparison'):
            expected.update(f'qualification/{folder}/{p.name}' for p in (ROOT/'qualification'/folder).glob('*.py'))
        report={'meta':{'branch_coverage':True},'files':{p:{'summary':{'missing_lines':0,'missing_branches':0,'excluded_lines':0}} for p in expected}}
        coverage_gate.check(report,full=True)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'report.json';write_json(p,report)
            with patch.object(sys,'argv',['coverage_gate.py',str(p),'--full']):
                runpy.run_path(coverage_gate.__file__,run_name='__main__')
        for field in ('missing_lines','missing_branches','excluded_lines'):
            broken=copy.deepcopy(report);broken['files']['qualification/comparison/runner.py']['summary'][field]=1
            with self.assertRaisesRegex(ValueError,'Incomplete coverage'):coverage_gate.check(broken,full=True)
        del report['files']['qualification/comparison/runner.py']
        with self.assertRaisesRegex(ValueError,'scope'):coverage_gate.check(report,full=True)

    def test_gate_cli_optional_report_and_feature(self):
        policy=ROOT/'qualification/policies/controls.json'
        report={'schema':1,'release_status':'NOT_QUALIFIED','mode':'feature','status':'PASS','verified_roles':{x:{'integrity':'PASS'} for x in ('baseline','candidate')},'parser_equal':True,'client_tests_equal':True,'dependency_differences':[],'delta':{k:[] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','header_changes','stage_removed','stage_metadata_changed','stage_added','elf_added','symbols_added','java_structure_added')}}
        report['delta']['symbols_added']=['new-api']
        decision=gate.assess(json.loads(policy.read_text()),{**report,'mode':'patch'})
        self.assertEqual(decision['status'],'NOT_QUALIFIED')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); rp=root/'report.json';write_json(rp,report)
            for i,extra in enumerate(([],['--report',str(rp)])):
                out=root/f'out{i}.json'
                with patch.object(sys,'argv',['gate','--policy',str(policy),'--out',str(out),*extra]),contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(gate.main(),1)
                data=json.loads(out.read_text());self.assertEqual(data['status'],'NOT_QUALIFIED');self.assertIn('NOT_QUALIFIED',stdout.getvalue())
                self.assertEqual(data['controls']['QUAL-004']['status'],'PENDING' if i==0 else 'PARTIAL')

    def test_analyze_cli_delegation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for passed in (True,False):
                with patch.object(sys,'argv',['analyze','--repo',tmp,'--downloads',str(root/'input'),'--out',str(root/'out')]),patch.object(analyze,'run',return_value=passed) as run:
                    self.assertEqual(analyze.main(),0 if passed else 1)
                    run.assert_called_once_with(root.resolve(),(root/'input').resolve(),(root/'out').absolute())

    def test_runner_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(sys,'argv',['runner','--repo',tmp,'--role','candidate','--output',str(root/'out')]),patch.object(runner,'build') as build:
                runner.main();build.assert_called_once_with(root.resolve(),'candidate',(root/'out').absolute())


class StaticPaths(unittest.TestCase):
    def test_java_api_scope_policy(self):
        self.assertTrue(analyze.java_api_target('stage-client/guacamole.war'))
        self.assertTrue(analyze.java_api_target('stage-client/extensions/guacamole-auth-ldap-1.6.1.jar'))
        self.assertFalse(analyze.java_api_target('stage-client/extensions/guava.jar'))
        self.assertTrue(analyze.guacamole_nested('WEB-INF/lib/guacamole-ext-1.6.1.jar'))
        self.assertFalse(analyze.guacamole_nested('WEB-INF/lib/guava.jar'))

    def test_added_symbols_archives_and_missing_flags(self):
        old={'type':'DYN','soname':[],'needed':[],'rpath':[],'exports':{},'fortify_symbols':[],'nx':True,'relro':True,'bind_now':True,'pie':False,'stack_protector':True,'no_wx_load':True,'no_textrel':True}
        b={'elf':{'base':old},'archives':{'obsolete.jar':{'classes':[],'entries':[]}},'headers':{},'stage':{}}
        new=copy.deepcopy(old);new['exports']['new']={'type':'FUNC'}
        c={'elf':{'base':new,'added':{**old,'nx':False}},'archives':{'new.jar':{'classes':[],'entries':[]}},'headers':{},'stage':{}}
        d=analyze.compare(b,c);self.assertEqual(d['symbols_added'],[{'file':'base','symbol':'new'}]);self.assertEqual(d['elf_added'],['added']);self.assertEqual(d['elf_hardening_regressions'],[{'file':'added','missing':'nx'}]);self.assertEqual(d['java_structure_added'],[{'archive':'new.jar','added':True}]);self.assertEqual(d['java_structure_changes'],[{'archive':'obsolete.jar','removed':True}])

    def test_elf_ignores_nonpublic_symbols(self):
        # readelf output fixture for non-exported symbol filtering.
        outputs=['  Type: DYN\n','  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RW 0x10\n  LOAD 0x0 0x0 0x0 0x1 0x1 R E 0x1000\n','','  1: 00000000 0 FUNC LOCAL DEFAULT 1 hidden\n  2: 00000000 0 FUNC GLOBAL HIDDEN 1 internal\n  3: 00000000 0 FUNC GLOBAL DEFAULT 1 public\n']
        with patch.object(analyze,'command',side_effect=outputs):
            info=analyze.elf_info(Path('fixture.so'))
        self.assertEqual(set(info['exports']),{'public'})

    @unittest.skipUnless(shutil.which('javac'),'JDK required')
    def test_java_wide_constants_lambda_signature_and_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=root/'Demo.java';src.write_text('public class Demo<T> { public static final long L=1234567890123L; public static final double D=1.25; public static Runnable action(){ return () -> {}; } }')
            subprocess.run(['javac','-d',tmp,str(src)],check=True,timeout=30)
            data=(root/'Demo.class').read_bytes(); api=java_api.class_api(data)
            self.assertTrue(api['attributes']);self.assertEqual(len(api['fields']),2)
            # Classfile constant pool starts at offset 10. Unknown tag is rejected.
            with self.assertRaisesRegex(ValueError,'Unknown constant pool tag'):java_api.class_api(data[:10]+b'\xff'+data[11:])
            jar=root/'fixture.jar'
            with zipfile.ZipFile(jar,'w') as z:
                z.writestr('META-INF/',b'');z.writestr('META-INF/info.txt',b'ordinary resource');z.writestr('Demo.class',data)
            self.assertEqual(java_api.archive_api(jar),{'Demo.class':api})

    def test_feature_candidate_suite_addition(self):
        fixture=pipeline_fixtures.RoleTransportTests('test_roundtrip');fixture.setUp();self.addCleanup(fixture.doCleanups)
        context={**fixture.context,'mode':'feature','role':'candidate'}
        effective=json.loads((fixture.root/'effective-manifest.json').read_text());effective['release']='ghe-comparison-candidate-'+context['pair_id']
        write_json(fixture.root/'effective-manifest.json',effective);(fixture.root/'evidence/effective-manifest.json').write_bytes((fixture.root/'effective-manifest.json').read_bytes())
        result=sealed.collect(fixture.root,fixture.out,context,fixture.env,fixture.maven)
        self.assertEqual(result['integrity'],'PASS');self.assertEqual(sum(result['suites'].values()),131)


class BuildOrchestrationTests(unittest.TestCase):
    def test_maven_ignores_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'empty').mkdir();(root/'a.jar').write_bytes(b'jar')
            self.assertEqual(set(runner.maven_inventory(root)),{'a.jar'})

    def test_probe_runner_process_contract(self):
        # Exercise Python process orchestration with a deterministic process fixture.
        # No sanitizer or native parser result is claimed by this unit test.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'src/libguac').mkdir(parents=True)
            row=campaign()['shards'][0];row.update(cases=6,valid=4,invalid=2,valid_pass=4,invalid_accept=1)
            result=subprocess.CompletedProcess([],0,json.dumps(row),'')
            with patch.object(probe.subprocess,'run',side_effect=[subprocess.CompletedProcess([],0),result]) as run,patch.object(probe.subprocess,'check_output',return_value='clang fixture'),patch.object(probe.time,'monotonic',side_effect=[1.0,2.0]):
                report=probe.run(root,root/'fixture.c',cases=6,shards=1)
                self.assertEqual(report['shards'],[row]);self.assertEqual(report['elapsed_seconds'],[1.0]);self.assertIn('-fsanitize=address,undefined',run.call_args_list[0].args[0]);self.assertEqual(run.call_args_list[1].args[0][1:],['6','0'])
            with self.assertRaisesRegex(ValueError,'Invalid campaign size'):probe.run(root,root/'fixture.c',cases=0)

    def test_build_orchestrates_all_steps_in_private_directory(self):
        pair,ref,contract,workflow,_=runner.inputs(ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);shutil.copyfile(ROOT/'branch-map.json',root/'branch-map.json');out=root/'out';cache=root/'cache';cache.mkdir()
            context={'role':'candidate'}; observed=[]
            def run(args,**kw):
                cwd=kw['cwd'];self.assertTrue(cwd.is_dir());self.assertEqual(cwd.parent,root);self.assertTrue((cwd/'release-manifest.json').is_file());self.assertEqual(kw['env']['GIT_CONFIG_VALUE_0'],str(cwd/'work/sources/client'));self.assertTrue(kw['check']);observed.append(args[-1]);return subprocess.CompletedProcess(args,0)
            def path(value):return cache if value=='/github/home/.m2' else Path(value)
            import build_report
            from qualification.evidence import collector
            with patch.dict(os.environ,{'GITHUB_JOB':'pair-build','GHE_CONTAINER':contract['container']}),patch.object(runner,'ci_context',return_value=context),patch.object(runner,'inputs',return_value=(pair,ref,contract,workflow,None)),patch.object(runner,'Path',side_effect=path),patch.object(runner.subprocess,'run',side_effect=run),patch.object(runner,'verify_sources') as verify,patch.object(build_report,'build_validation') as build_validation,patch.object(build_report,'native_tests') as native_tests,patch.object(probe,'run',return_value={'fixture':True}),patch.object(sealed,'write') as write,patch.object(sealed,'collect') as collect,patch.object(collector,'environment',return_value={'fixture':'environment'}),patch.object(runner,'maven_inventory',return_value={'fixture.jar':'a'*64}),contextlib.redirect_stdout(io.StringIO()):
                runner.build(root,'candidate',out)
                self.assertEqual(observed,[runner.extract_steps(workflow)[name] for name in runner.STEPS]);self.assertEqual(verify.call_count,2);build_validation.assert_called_once();native_tests.assert_called_once();write.assert_called_once();collect.assert_called_once();self.assertEqual(collect.call_args.args[1:4],(out,context,{'fixture':'environment'}))
            self.assertFalse(any(root.glob('ghe-pair-*')))


class LabCliTests(unittest.TestCase):
    def test_signed_cli_success_block_and_invalid(self):
        fixture=lab_fixtures.LabEvidenceTests('test_signed_report_never_authorizes_publication');fixture.setUp();self.addCleanup(fixture.doCleanups)
        root=fixture.root;policy=root/'policy.json';subject=root/'subject.json';write_json(policy,fixture.policy);write_json(subject,fixture.subject)
        # Real signatures and verifier, frozen clock only for the historical fixture.
        original=lab.assess
        def at_fixture_time(*a,**kw):return original(*a,**kw,now=fixture.now)
        args=['lab','--evidence',str(root),'--policy',str(policy),'--subject',str(subject),'--pair-report',str(fixture.pair),'--artifact',str(fixture.artifact),'--lab-key',str(fixture.keys['lab'][1]),'--reviewer-key',str(fixture.keys['reviewer'][1])]
        for i,expected in enumerate((0,1,1)):
            if i==1:fixture.report['checks']['rdp']['status']='NOT_RUN'
            fixture.prepare()
            if i==2:(root/'lab.sig').write_bytes(b'bad')
            out=root/f'out{i}.json'
            with patch.object(sys,'argv',[*args,'--out',str(out)]),patch.object(lab,'assess',side_effect=at_fixture_time),contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(lab.main(),expected)
            if i<2:self.assertEqual(json.loads(out.read_text())['status'],'EVIDENCE_ACCEPTED' if i==0 else 'NOT_QUALIFIED')
            else:self.assertFalse(out.exists());self.assertIn('NOT_QUALIFIED',stdout.getvalue())


if __name__=='__main__':unittest.main()
