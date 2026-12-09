"""Local integration/negative tests for the pair transport and comparison tooling."""
import copy
import json
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import yaml
import test_evidence
from test_evidence import write
from qualification.comparison import analyze, probe, runner, sealed, gate

ROOT=Path(__file__).resolve().parents[1]


def campaign():
    rows=[dict(shard=i,cases=10_000_000,valid=6_000_000,invalid=4_000_000,
               valid_pass=6_000_000,known_boundary_rejections=0,invalid_accept=2_000_000,
               failures=0,sha256=f'{i+1:064x}') for i in range(5)]
    return {'cases_per_shard':10_000_000,'shards':rows,'elapsed_seconds':[1]*5,
            'sanitizers':['address','undefined'],'compiler':'clang fixture'}


class RoleTransportTests(unittest.TestCase):
    def setUp(self):
        fixture=test_evidence.EvidenceTests('test_roundtrip');fixture.setUp();self.addCleanup(fixture.doCleanups)
        self.f=fixture;self.root=fixture.root;self.parent=fixture.parent
        self.context={**fixture.context,'role':'baseline','mode':'self-check','pair_id':'a'*64,
                      'build_contract':'b'*64,'container':'debian:13@sha256:'+'c'*64}
        effective=json.loads((self.root/'effective-manifest.json').read_text());effective['release']='ghe-comparison-baseline-'+'a'*64
        write(self.root/'effective-manifest.json',effective)
        (self.root/'evidence/effective-manifest.json').write_bytes((self.root/'effective-manifest.json').read_bytes())
        write(self.root/'evidence/maven-client-build.log','[INFO] --- frontend:1.12.1:karma (run-tests) @ guacamole-common-js ---\nTOTAL: 15 SUCCESS\n[INFO] BUILD SUCCESS\n')
        write(self.root/'sources/client/test/target/surefire-reports/TEST-Demo.xml','<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="Demo" name="test"/></testsuite>')
        write(self.root/'evidence/parser-probe.json',campaign())
        # Actual role collection captures metadata separately.
        self.env={name:(self.root/'evidence'/name).read_text() for name in sealed.META}
        for name in sealed.META: (self.root/'evidence'/name).unlink()
        (self.root/'run-context.json').unlink()
        self.maven={'org/apache/test/1/test-1.jar':'d'*64}
        self.out=self.parent/'output'

    def seal(self):
        return sealed.collect(self.root,self.out,self.context,self.env,self.maven)

    def test_roundtrip(self):
        first=self.seal(); self.assertEqual(first['integrity'],'PASS');self.assertEqual(sum(first['suites'].values()),131)
        self.assertEqual(sealed.open_verified(self.out,self.parent/'extracted',self.context),first)
        self.assertEqual(first['release'],'NOT_QUALIFIED')

    def test_cross_role_rejected(self):
        self.seal()
        with self.assertRaises(ValueError): sealed.open_verified(self.out,self.parent/'extracted',{**self.context,'role':'candidate'})

    def test_run_attempt_rejected(self):
        self.seal()
        with self.assertRaises(ValueError): sealed.open_verified(self.out,self.parent/'extracted',{**self.context,'run_attempt':2})

    def test_bad_manifest_rejected(self):
        self.seal();path=self.out/'manifest.json';data=json.loads(path.read_text());data['items'].pop('stage-client/guacamole.war');write(path,data)
        with self.assertRaises(ValueError): sealed.open_verified(self.out,self.parent/'extracted',self.context)

    def test_wrong_report(self):
        self.seal();write(self.out/'verification.json',{'integrity':'PASS'})
        with self.assertRaisesRegex(ValueError,'disagreement'): sealed.open_verified(self.out,self.parent/'extracted',self.context)

    def test_missing_stage_rejected_and_cleanup(self):
        (self.root/'stage-client/guacamole.war').unlink()
        with self.assertRaises(ValueError):self.seal()
        self.assertFalse(self.out.exists())

    def test_wrong_maven_inventory(self):
        self.maven={'../outside':'e'*64}
        with self.assertRaises(ValueError):self.seal()
        self.assertFalse(self.out.exists())

    def test_native_test_failure(self):
        path=next((self.root/'sources/server').rglob('*.trs'));write(path,':test-result: FAIL\n:global-test-result: FAIL\n')
        with self.assertRaisesRegex(ValueError,'Failed native suite'):self.seal()

    def test_unsafe_stage_link(self):
        self.f.link.unlink();self.f.link.symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):self.seal()


class ProbeTests(unittest.TestCase):
    def test_campaign_valid_and_strict_comparison(self):
        result=campaign();self.assertTrue(probe.compare(result,copy.deepcopy(result)))
        other=copy.deepcopy(result);other['shards'][1]['sha256']='e'*64
        self.assertFalse(probe.compare(result,other))

    def test_timing_is_observational(self):
        b=campaign();c=campaign();c['elapsed_seconds']=[2]*5
        result=probe.timing(b,c)
        self.assertEqual(result['candidate_over_baseline_seconds'],2)
        self.assertEqual(result['cases_per_role'],50_000_000)
        self.assertIn('non-gating',result['scope'])

    def test_invalid_campaign_rejected(self):
        for key,value in [('cases',9),('failures',1),('valid',True),('invalid_accept',9_000_000),('known_boundary_rejections',10_000_000),('sha256','no')]:
            with self.subTest(key=key):
                result=campaign();result['shards'][0][key]=value
                with self.assertRaises(ValueError):probe.compare(result,result)
        for key,value in [('sanitizers',[]),('cases_per_shard',1),('elapsed_seconds',[0]*5),('compiler','')]:
            result=campaign();result[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):probe.compare(result,result)

    def test_reduced_scope(self):
        row=campaign()['shards'][0];row.update(cases=6,valid=4,invalid=2,valid_pass=4,invalid_accept=1)
        self.assertEqual(probe.validate([row],6,1),[row])


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)

    def test_real_elf(self):
        if not shutil.which('readelf'):self.skipTest('binutils missing')
        info=analyze.elf_info(Path('/usr/bin/true'))
        self.assertIn(info['type'],('DYN','EXEC'));self.assertTrue(info['nx']);self.assertTrue(info['no_wx_load'])
        self.assertIsInstance(info['exports'],dict)

    def test_real_shared_library_symbol_loss(self):
        if not shutil.which('gcc') or not shutil.which('readelf'):self.skipTest('compiler or binutils missing')
        source=self.path/'test.c';write(source,'int exported(void){return 1;}\nint removed(void){return 2;}\n')
        b=self.path/'baseline.so';c=self.path/'candidate.so'
        args=['gcc','-shared','-fPIC','-Wl,-soname,libtest.so.1,-z,relro,-z,now']
        subprocess.run(args+[str(source),'-o',str(b)],check=True,timeout=30)
        write(source,'int exported(void){return 2;}\n');subprocess.run(args+[str(source),'-o',str(c)],check=True,timeout=30)
        def manifest(path):return {'elf':{'test':analyze.elf_info(path)},'archives':{},'headers':{},'stage':{}}
        delta=analyze.compare(manifest(b),manifest(c));self.assertIn('removed',{x.get('symbol') for x in delta['abi_changes']})
        self.assertFalse(delta['elf_hardening_regressions'])

    def test_zip_structural_inventory(self):
        path=self.path/'test.war'
        with zipfile.ZipFile(path,'w') as z:z.writestr('WEB-INF/classes/Test.class',b'fixture')
        self.assertEqual(analyze.archive_index(path)['classes'],['WEB-INF/classes/Test.class'])
        with zipfile.ZipFile(path,'w') as z:z.writestr('../outside',b'bad')
        with self.assertRaises(ValueError):analyze.archive_index(path)

    def test_zip_duplicate(self):
        path=self.path/'test.jar'
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with zipfile.ZipFile(path,'w') as z:z.writestr('x',b'a');z.writestr('x',b'b')
        with self.assertRaises(ValueError):analyze.archive_index(path)

    def test_stage_metadata_change_and_new_java_entries(self):
        base={'elf':{},'archives':{'test.war':{'entries':['a'],'classes':[]}},'headers':{},'stage':{'link':{'type':'symlink','mode':511,'target':'old'},'file':{'type':'file','mode':420,'sha256':'a'}}}
        candidate=copy.deepcopy(base);candidate['stage']['link']['target']='new';candidate['stage']['file']['mode']=438;candidate['archives']['test.war']['entries'].append('b')
        delta=analyze.compare(base,candidate)
        self.assertEqual(delta['stage_metadata_changed'],['file','link'])
        self.assertEqual(delta['java_structure_added'],[{'archive':'test.war','added_entries':['b']}])

    def test_structural_regressions(self):
        template={'elf':{},'archives':{'test.war':{'entries':['a','b'],'classes':['b']}},'headers':{'x.h':'a'},'stage':{'x':1}}
        candidate=copy.deepcopy(template);candidate['archives']['test.war']['classes']=[];candidate['headers']['x.h']='b';candidate['stage']={}
        delta=analyze.compare(template,candidate)
        self.assertEqual(delta['header_changes'],['x.h']);self.assertEqual(delta['stage_removed'],['x']);self.assertTrue(delta['java_structure_changes'])


class RunnerTests(unittest.TestCase):
    def test_contract_and_workflows(self):
        pair,ref,contract,workflow,result=runner.inputs(ROOT)
        self.assertEqual(result['mode'],'patch');self.assertEqual(set(result['changed']),{'server','client'})
        for path in (ROOT/'.github/workflows').glob('*.yml'):
            data=yaml.load(path.read_text(),Loader=yaml.BaseLoader)
            self.assertNotIn('pull_request',data['on']);self.assertIn('workflow_dispatch',data['on'])
            self.assertEqual(data['on']['push']['branches'],['ghe/feature/qualification-framework'])
            for job in data['jobs'].values():
                for step in job.get('steps',[]):
                    if step.get('shell')=='bash' and 'run' in step:
                        subprocess.run(['bash','-n'],input=step['run'],text=True,check=True,timeout=15)
                    uses=step.get('uses','')
                    if '@' in uses and all(c in '0123456789abcdef' for c in uses.rsplit('@',1)[1]):
                        self.assertEqual(len(uses.rsplit('@',1)[1]),40,uses)
        qualification=yaml.load((ROOT/'.github/workflows/qualification.yml').read_text(),Loader=yaml.BaseLoader)
        qualification_install=next(x for x in qualification['jobs']['framework-tests']['steps'] if x.get('name')=='Install qualification dependencies')
        self.assertIn('build-essential',qualification_install['run'])
        invocation=next(x for x in qualification['jobs']['framework-tests']['steps'] if x.get('name')=='Validate invocation')
        self.assertIn('git -c safe.directory="$GITHUB_WORKSPACE" rev-parse HEAD',invocation['run'])
        workflow=yaml.load((ROOT/'.github/workflows/build-release.yml').read_text(),Loader=yaml.BaseLoader)
        build_install=next(x for x in workflow['jobs']['build']['steps'] if x.get('name')=='Install build and test dependencies')
        self.assertIn('gettext-base',build_install['run'])
        pair_install=next(x for x in workflow['jobs']['pair-build']['steps'] if x.get('name')=='Install comparison bootstrap dependencies')
        self.assertIn('libclang-rt-dev',pair_install['run'])
        self.assertEqual(workflow['jobs']['pair-build']['container']['image'],contract['container'])
        self.assertEqual(workflow['jobs']['pair-build']['strategy']['matrix']['role'],['baseline','candidate'])
        self.assertEqual(workflow['jobs']['compare-pair']['needs'],'pair-build')
        self.assertIn('exit 1',workflow['jobs']['build']['steps'][0]['run'])
        self.assertEqual(workflow['jobs']['publish']['if'],'${{ false }}')
        step=next(x for x in workflow['jobs']['build']['steps'] if x.get('name')=='Capture build environment and package result')
        self.assertEqual(step['if'],"${{ !((github.event_name == 'workflow_dispatch' && inputs.qualify_baseline) || (github.event_name == 'push' && github.ref == 'refs/heads/ghe/feature/qualification-framework')) }}")

    def test_maven_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);write(root/'x/test.jar','a');write(root/'x/test.pom','b');write(root/'x/test.lastUpdated','c')
            self.assertEqual(set(runner.maven_inventory(root)),{'x/test.jar','x/test.pom'})
            (root/'link').symlink_to(root/'x')
            with self.assertRaises(ValueError):runner.maven_inventory(root)

    def test_context_checkout_and_run_binding(self):
        # Keep this test hermetic: packaged source trees intentionally do not
        # contain the repository .git directory, while ci_context must reject
        # a non-Git CI workspace. Recreate only the reviewed contract inputs in
        # a disposable Git checkout instead of depending on ROOT/.git.
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp)
            shutil.copytree(ROOT/'qualification/baseline',repo/'qualification/baseline')
            shutil.copytree(ROOT/'qualification/comparison',repo/'qualification/comparison')
            subprocess.run(['git','init','-q',str(repo)],check=True,timeout=30)
            sha='a'*40
            env={'GITHUB_EVENT_NAME':'workflow_dispatch','GHE_QUALIFICATION':'pair','GITHUB_REPOSITORY':'grisno/ghe-distribution','GITHUB_REF':'refs/heads/ghe/feature/qualification-framework','GITHUB_SHA':sha,'GHE_EXPECTED_SHA':sha,'GITHUB_WORKSPACE':str(repo),'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'1'}
            with patch.object(runner.subprocess,'check_output',return_value=sha+'\n'):
                self.assertEqual(runner.ci_context(repo,'baseline',env)['distribution_commit'],sha)
                push={**env,'GITHUB_EVENT_NAME':'push'}
                self.assertEqual(runner.ci_context(repo,'candidate',push)['distribution_commit'],sha)
                with self.assertRaises(ValueError): runner.ci_context(repo,'candidate',{**push,'GITHUB_REF':'refs/heads/main'})
                for key,value in [('GITHUB_EVENT_NAME','schedule'),('GITHUB_REF','refs/pull/1/merge'),('GHE_EXPECTED_SHA','b'*40),('GITHUB_WORKSPACE','/tmp'),('GITHUB_RUN_ID','0')]:
                    with self.subTest(key=key),self.assertRaises(ValueError):runner.ci_context(repo,'candidate',{**env,key:value})


class GateTests(unittest.TestCase):
    def setUp(self):self.policy=json.loads((ROOT/'qualification/policies/controls.json').read_text())
    def test_incomplete_gate_never_authorizes_release(self):
        decision=gate.assess(self.policy,None);self.assertEqual(decision['status'],'NOT_QUALIFIED');self.assertEqual(len(decision['blocking_controls']),14)
        report={'schema':1,'release_status':'NOT_QUALIFIED','mode':'self-check','status':'PASS','verified_roles':{x:{'integrity':'PASS'} for x in ('baseline','candidate')},'parser_equal':True,'client_tests_equal':True,'dependency_differences':[],'delta':{k:[] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','header_changes','stage_removed','stage_metadata_changed','stage_added','elf_added','symbols_added','java_structure_added')}}
        decision=gate.assess(self.policy,report);self.assertEqual(decision['status'],'NOT_QUALIFIED');self.assertEqual(decision['controls']['QUAL-004']['status'],'PARTIAL');self.assertEqual(decision['controls']['QUAL-010']['status'],'PENDING')
        report['parser_equal']=False
        with self.assertRaises(ValueError):gate.assess(self.policy,report)
    def test_exact_patch_header_review(self):
        pair=runner.inputs(ROOT)[0]
        contexts={role:{'server':pair[role]['server']} for role in ('baseline','candidate')}
        self.assertEqual({role:c['server'] for role,c in contexts.items()},gate.REVIEWED_PATCH_SOURCES)
        names=sorted(gate.REVIEWED_PATCH_HEADERS)
        digests=copy.deepcopy(gate.REVIEWED_PATCH_HEADERS)
        delta={k:[] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','stage_removed','stage_metadata_changed','stage_added','elf_added','symbols_added','java_structure_added')}
        delta.update(header_changes=names,header_digests=digests)
        report={'schema':1,'release_status':'NOT_QUALIFIED','mode':'patch','status':'PASS','contexts':contexts,
                'verified_roles':{x:{'integrity':'PASS'} for x in ('baseline','candidate')},
                'parser_equal':True,'client_tests_equal':True,'dependency_differences':[],'delta':delta}
        self.assertEqual(gate.unreviewed_headers('patch',contexts,delta),[])
        self.assertEqual(gate.assess(self.policy,report)['status'],'NOT_QUALIFIED')
        for mode,ctx in [('feature',contexts),('self-check',contexts),('patch',{}),
                         ('patch',{'baseline':contexts['baseline'],'candidate':{'server':{'commit':'f'*40}}})]:
            with self.subTest(mode=mode,ctx=ctx):
                self.assertEqual(gate.unreviewed_headers(mode,ctx,delta),names)
        for replacement in ([None,digests[names[0]][1]],[digests[names[0]][0],None],['f'*64,digests[names[0]][1]],[digests[names[0]][0],'f'*64]):
            broken=copy.deepcopy(report);broken['delta']['header_digests'][names[0]]=replacement
            broken['delta']['header_unreviewed']=[]
            with self.subTest(replacement=replacement),self.assertRaisesRegex(ValueError,'Unreviewed header'):
                gate.assess(self.policy,broken)
        broken=copy.deepcopy(report);broken['delta']['header_changes'].append('other.h')
        with self.assertRaisesRegex(ValueError,'Unreviewed header'):gate.assess(self.policy,broken)
        broken=copy.deepcopy(report);del broken['delta']['header_digests']
        with self.assertRaisesRegex(ValueError,'Unreviewed header'):gate.assess(self.policy,broken)

    def test_invalid_policy_rejected(self):
        self.policy['profiles']['release_l4']['required'].pop()
        with self.assertRaises(ValueError):gate.assess(self.policy,None)


if __name__=='__main__':unittest.main()
