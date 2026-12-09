"""Local fixture integration through real Git, ELF, Java and evidence transport.

These are deliberately synthetic application artifacts; no Guacamole CI claim.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from qualification.comparison import analyze, runner, sealed
from qualification.evidence.integrity import inventory
from qualification.evidence.policy import CORE_FILES, NATIVE_EXECUTABLES, LIBDIR, LIBRARIES
import test_comparison_pipeline as fixtures
ROOT=fixtures.ROOT
from test_evidence import write


class ToolchainNormalizationTests(unittest.TestCase):
    def test_firefox_warning_pid_is_not_toolchain_identity(self):
        warning='Sandbox: CanCreateUserNamespace() clone() failure: EPERM'
        baseline=f'OS version: 7.0.0-1020-azure\n[9111] {warning}\nMozilla Firefox 153.8.0esr\n'
        candidate=baseline.replace('[9111]', '[9112]')
        normalized=analyze.normalize_toolchain_text(baseline)
        self.assertIn('[pid] '+warning, normalized)
        self.assertEqual(normalized, analyze.normalize_toolchain_text(candidate))
        for changed in (
            candidate.replace('153.8.0esr','153.9.0esr'),
            candidate.replace('EPERM','EACCES'),
            candidate.replace(f'[9112] {warning}\n',''),
            candidate.replace('7.0.0-1020-azure','7.0.0-1021-azure'),
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(normalized, analyze.normalize_toolchain_text(changed))


class RunnerKernelTests(unittest.TestCase):
    def test_only_single_known_maven_host_build_is_observational(self):
        baseline='Apache Maven 3.9.9\nOS name: "linux", version: "7.0.0-1018-aws", arch: "amd64", family: "unix"\nMozilla Firefox 153.8.0esr\n'
        candidate=baseline.replace('1018-aws','1020-azure')
        identity,versions=analyze.client_toolchain_identity(baseline)
        self.assertEqual(versions,['7.0.0-1018-aws'])
        self.assertEqual(analyze.client_toolchain_identity(candidate),(identity,['7.0.0-1020-azure']))
        for changed in (
            candidate.replace('7.0.0','7.0.1'),
            candidate.replace('1020-azure','1020-other'),
            candidate.replace('amd64','arm64'),
            candidate.replace('linux','windows'),
            candidate.replace('unix','other'),
            candidate.replace('3.9.9','3.9.10'),
            candidate.replace('153.8.0esr','153.9.0esr'),
            candidate+candidate.splitlines()[1]+'\n',
            candidate.replace(candidate.splitlines()[1]+'\n',''),
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(analyze.client_toolchain_identity(changed)[0],identity)


@unittest.skipUnless(all(shutil.which(x) for x in ('gcc','javac','readelf')), 'Local compiler/toolchain required')
class PairIntegration(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.RoleTransportTests('test_roundtrip');fixture.setUp();self.addCleanup(fixture.doCleanups)
        self.f=fixture;self.parent=fixture.parent;self.root=fixture.root
        source=self.parent/'demo.c';source.write_text('int api(int v){return v;}\n')
        library=self.parent/'libdemo.so';subprocess.run(['gcc','-shared','-fPIC','-Wl,-z,relro,-z,now',str(source),'-o',str(library)],check=True,timeout=30)
        for path in NATIVE_EXECUTABLES:shutil.copyfile('/usr/bin/true',self.root/path)
        for path in {LIBDIR+n+'.so.'+v for n,v in LIBRARIES.items()} | {p for p in CORE_FILES if p.startswith('stage-native/') and p.endswith('.so')}:
            shutil.copyfile(library,self.root/path)
        write(self.root/'stage-native/usr/local/include/guacamole/demo.h','int api(int);\n')
        java=self.parent/'Demo.java';java.write_text('public class Demo { public int value(){return 1;} }\n');subprocess.run(['javac','-d',str(self.parent),str(java)],check=True,timeout=30)
        for path in (p for p in CORE_FILES if p.startswith('stage-client/')):
            with zipfile.ZipFile(self.root/path,'w') as archive:archive.write(self.parent/'Demo.class','Demo.class')
        third_party=self.root/'stage-client/extensions/third-party.jar';third_party.parent.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(third_party,'w') as archive:archive.write(self.parent/'Demo.class','Demo.class')
        items=inventory(self.root,('stage-native',))
        for stage,name in [('stage-native','native-files.sha256'),('stage-client','client-files.sha256')]:
            write(self.root/'evidence'/name,''.join(f"{m['sha256']}  work/{p}\n" for p,m in sorted(items.items()) if p.startswith(stage+'/') and m['type']=='file'))
        active,ref,contract,workflow,_=runner.inputs(ROOT)
        from qualification.comparison.pair import validate_pair
        pair=json.loads((ROOT/'qualification/comparison/pair-self-check.json').read_text())
        validated=validate_pair(pair,ref,contract,workflow)
        self.self_check_inputs=patch.object(runner,'inputs',return_value=(pair,ref,contract,workflow,validated))
        self.self_check_inputs.start();self.addCleanup(self.self_check_inputs.stop)
        self.pair_id=validated['pair_id'];self.contexts={role:{**fixture.context,'role':role,'pair_id':self.pair_id} for role in ('baseline','candidate')}

    def seal_pair(self,regress=False,toolchain_regress=False,header_regress=False):
        downloads=self.parent/'downloads';downloads.mkdir()
        for role in ('baseline','candidate'):
            root=self.parent/role;shutil.copytree(self.root,root,symlinks=True)
            manifest=json.loads((root/'effective-manifest.json').read_text());manifest['release']='ghe-comparison-'+role+'-'+self.pair_id
            write(root/'effective-manifest.json',manifest);(root/'evidence/effective-manifest.json').write_bytes((root/'effective-manifest.json').read_bytes())
            if regress and role=='candidate':
                path=root/'sources/client/test/target/surefire-reports/TEST-Demo.xml';path.write_text(path.read_text().replace('name="test"','name="changed"'))
            if header_regress and role=='candidate':
                write(root/'stage-native/usr/local/include/guacamole/demo.h','int api(long);\n')
                items=inventory(root,('stage-native',))
                write(root/'evidence/native-files.sha256',''.join(f"{m['sha256']}  work/{p}\n" for p,m in sorted(items.items()) if p.startswith('stage-native/') and m['type']=='file'))
            if toolchain_regress and role=='candidate':
                path=root/'evidence/client-toolchain.txt'
                path.write_text(path.read_text().replace('Apache Maven 3.9.9','Apache Maven 3.9.10'))
            sealed.collect(root,downloads/role,self.contexts[role],self.f.env,self.f.maven)
        return downloads

    def test_pair_self_check_real_tools_and_sealed_transport(self):
        downloads=self.seal_pair();out=self.parent/'comparison.json'
        with patch.dict(os.environ,{'GITHUB_JOB':'compare-pair'}), patch.object(runner,'ci_context',side_effect=lambda repo,role,env:self.contexts[role]):
            self.assertTrue(analyze.run(ROOT,downloads,out))
        report=json.loads(out.read_text());self.assertEqual(report['status'],'PASS');self.assertTrue(report['client_tests_equal']);self.assertEqual(report['release_status'],'NOT_QUALIFIED')

    def test_removed_test_identity_rejected(self):
        downloads=self.seal_pair(regress=True);out=self.parent/'comparison.json'
        with patch.dict(os.environ,{'GITHUB_JOB':'compare-pair'}), patch.object(runner,'ci_context',side_effect=lambda repo,role,env:self.contexts[role]):
            self.assertFalse(analyze.run(ROOT,downloads,out))
        self.assertFalse(json.loads(out.read_text())['client_tests_equal'])

    def test_changed_toolchain_rejected(self):
        downloads=self.seal_pair(toolchain_regress=True);out=self.parent/'comparison.json'
        with patch.dict(os.environ,{'GITHUB_JOB':'compare-pair'}), patch.object(runner,'ci_context',side_effect=lambda repo,role,env:self.contexts[role]):
            self.assertFalse(analyze.run(ROOT,downloads,out))
        self.assertEqual(json.loads(out.read_text())['dependency_differences'],['client-toolchain.txt'])

    def test_unreviewed_header_rejected_in_sealed_pair(self):
        downloads=self.seal_pair(header_regress=True);out=self.parent/'comparison.json'
        with patch.dict(os.environ,{'GITHUB_JOB':'compare-pair'}), patch.object(runner,'ci_context',side_effect=lambda repo,role,env:self.contexts[role]):
            self.assertFalse(analyze.run(ROOT,downloads,out))
        delta=json.loads(out.read_text())['delta']
        name='stage-native/usr/local/include/guacamole/demo.h'
        self.assertEqual(delta['header_changes'],[name])
        self.assertEqual(delta['header_unreviewed'],[name])
        self.assertNotEqual(*delta['header_digests'][name])

    def test_non_elf_required_file_rejected(self):
        write(self.root/NATIVE_EXECUTABLES[0],'not an executable')
        with self.assertRaisesRegex(ValueError,'Expected native ELF missing'):analyze.scan(self.root)


class LocalGitIdentity(unittest.TestCase):
    def test_real_git_role_identity_and_ancestry(self):
        def git(p,*args):return subprocess.check_output(['git','-C',str(p),*args],text=True,stderr=subprocess.STDOUT,timeout=15).strip()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);baseline={};candidate={}
            for component in ('server','client'):
                path=root/'sources'/component;path.mkdir(parents=True);git(path,'init','-q');git(path,'config','user.name','Local fixture');git(path,'config','user.email','fixture@example.invalid')
                write(path/'source.txt','base');git(path,'add','source.txt');git(path,'commit','-qm','base');head=git(path,'rev-parse','HEAD');tree=git(path,'rev-parse','HEAD^{tree}')
                branch='ghe/staging/1.6.1';git(path,'update-ref','refs/remotes/origin/'+branch,head);baseline[component]={'repository':'grisno/guacamole-'+component,'branch':branch,'commit':head,'tree':tree}
                write(path/'source.txt','candidate');git(path,'commit','-qam','candidate');head=git(path,'rev-parse','HEAD');tree=git(path,'rev-parse','HEAD^{tree}');branch='ghe/feature/1.6.1/fixture';git(path,'update-ref','refs/remotes/origin/'+branch,head);candidate[component]={**baseline[component],'branch':branch,'commit':head,'tree':tree}
            pair={'baseline':baseline,'candidate':candidate,'target':{'test':'fixture'}};write(root/'effective-manifest.json',{'target':pair['target'],**candidate})
            self.assertEqual(runner.verify_sources(root,pair,'candidate')['sources'],candidate)
            write(root/'sources/client/source.txt','dirty')
            with self.assertRaises(ValueError):runner.verify_sources(root,pair,'candidate')
            for component in ('server','client'):
                path=root/'sources'/component
                git(path,'reset','--hard');git(path,'checkout','--detach',baseline[component]['commit'])
            write(root/'effective-manifest.json',{'target':pair['target'],**baseline})
            self.assertEqual(runner.verify_sources(root,pair,'baseline')['sources'],baseline)


if __name__=='__main__':unittest.main()
