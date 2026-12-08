import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evidence import collector
from evidence.integrity import inventory, load, record, verify
from evidence.policy import LIBDIR, LINKS, PACKAGES
from evidence.transport import pack, unpack_verify
from evidence.verify_ci import verify_download
import test_evidence
from test_evidence import write


class TransportTests(unittest.TestCase):
    def setUp(self):
        fixture=test_evidence.EvidenceTests('test_roundtrip'); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        self.f=fixture; self.root=fixture.root; self.parent=fixture.parent; self.context=fixture.context
        self.manifest=fixture.manifest; self.archive=self.parent/'archive.tar.gz'
        self.repo=self.parent/'repo'; self.repo.mkdir()
        subprocess.run(['git','init','-q',str(self.repo)],check=True)
        write(self.repo/'qualification/baseline/1.6.1.json',{'target':self.context['target'],'server':self.context['server'],'client':self.context['client']})
        subprocess.run(['git','-C',str(self.repo),'add','.'],check=True)
        subprocess.run(['git','-C',str(self.repo),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture'],check=True)
        self.context['distribution_commit']=subprocess.check_output(['git','-C',str(self.repo),'rev-parse','HEAD'],text=True).strip()
        write(self.root/'run-context.json',self.context)
        self.env={'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REF':'refs/heads/ghe/feature/qualification-framework','GHE_QUALIFICATION':'baseline','GHE_EXPECTED_SHA':self.context['distribution_commit'],'GITHUB_SHA':self.context['distribution_commit'],'GITHUB_REPOSITORY':self.context['repository'],'GITHUB_WORKSPACE':str(self.repo),'GITHUB_RUN_ID':str(self.context['run_id']),'GITHUB_RUN_ATTEMPT':'1'}

    def seal(self):
        record(self.root,self.manifest,self.context)
        pack(self.root,self.archive,self.manifest,self.context)

    def unpack(self):
        return unpack_verify(self.archive,self.parent/'extracted',self.manifest,self.context)

    def test_roundtrip_modes_links_empty_dirs(self):
        (self.root/'stage-native/usr/local/sbin/guacd').chmod(0o751)
        (self.root/'stage-client/empty').mkdir(mode=0o750)
        self.seal(); self.assertEqual(self.unpack()['symlinks'],14)
        self.assertEqual(inventory(self.root,('stage-native',)),inventory(self.parent/'extracted',('stage-native',)))

    def test_manifest_link_policy_missing(self):
        self.f.link.unlink()
        with self.assertRaisesRegex(ValueError,'symlink topology'): self.seal()

    def test_manifest_link_policy_wrong_target(self):
        self.f.link.unlink(); self.f.link.symlink_to('libguac-terminal.so.2.0.1')
        with self.assertRaisesRegex(ValueError,'symlink topology'): self.seal()

    def test_metadata_wrong_os(self):
        write(self.root/'evidence/os-release.txt','ID=ubuntu\nVERSION_ID=13\n')
        with self.assertRaisesRegex(ValueError,'OS not'): self.seal()

    def test_metadata_missing_package(self):
        write(self.root/'evidence/debian-packages.txt','git\t1.0\n')
        with self.assertRaisesRegex(ValueError,'Missing installed'): self.seal()

    def test_metadata_duplicate_package(self):
        p=self.root/'evidence/debian-packages.txt'; p.write_text(p.read_text()+'git\t1.0\n')
        with self.assertRaisesRegex(ValueError,'duplicate package'): self.seal()

    def test_metadata_wrong_architecture(self):
        write(self.root/'evidence/architecture.txt','arm64\n')
        with self.assertRaisesRegex(ValueError,'Architecture mismatch'): self.seal()

    def test_metadata_wrong_toolchain(self):
        p=self.root/'evidence/native-toolchain.txt'; p.write_text(p.read_text().replace('freerdp_major=3','freerdp_major=2'))
        with self.assertRaisesRegex(ValueError,'Native toolchain mismatch'): self.seal()

    def test_metadata_root_client_build(self):
        p=self.root/'evidence/client-toolchain.txt'; p.write_text(p.read_text().replace('build_uid=1001','build_uid=0'))
        with self.assertRaisesRegex(ValueError,'Client toolchain evidence'): self.seal()

    def test_metadata_duplicate_client_identity(self):
        p=self.root/'evidence/client-toolchain.txt'
        original=p.read_text()
        for field in ('build_user', 'build_uid', 'build_gid'):
            with self.subTest(field=field):
                original_line=next(line for line in original.splitlines() if line.startswith(field+'='))
                p.write_text(original+original_line+'\n')
                with self.assertRaisesRegex(ValueError,'duplicate or missing build identity'):
                    self.seal()
        p.write_text(original+'build_uid=0\n')
        with self.assertRaisesRegex(ValueError,'duplicate or missing build identity'):
            self.seal()
        p.write_text(original)

    def test_native_executable_mode(self):
        (self.root/'stage-native/usr/local/sbin/guacd').chmod(0o644)
        with self.assertRaisesRegex(ValueError,'executable bit'): self.seal()

    @unittest.skipUnless(os.geteuid()==0,'Requires root to reproduce runner ownership')
    def test_ci_workspace_owner_differs(self):
        import pwd
        owner=pwd.getpwnam('nobody')
        os.chown(self.repo,owner.pw_uid,owner.pw_gid)
        self.assertEqual(collector.ci_context(self.repo,self.env),self.context)

    def test_metadata_wrong_source(self):
        p=self.root/'evidence/server-source.env'; p.write_text(p.read_text().replace(self.context['server']['tree'],'f'*40))
        with self.assertRaisesRegex(ValueError,'Source evidence mismatch'): self.seal()

    def test_tar_extra_duplicate_traversal_hardlink_rejected(self):
        self.seal()
        original=self.archive.read_bytes()
        for kind,name in [(tarfile.REGTYPE,'unexpected'),(tarfile.REGTYPE,'../outside'),(tarfile.REGTYPE,'effective-manifest.json'),(tarfile.LNKTYPE,'unexpected')]:
            with self.subTest(kind=kind,name=name):
                alt=self.parent/'alt.tar.gz'
                with tarfile.open(self.archive,'r:gz') as old,tarfile.open(alt,'w:gz') as new:
                    for m in old:
                        new.addfile(m,old.extractfile(m) if m.isfile() else None)
                    m=tarfile.TarInfo(name); m.type=kind; m.linkname='effective-manifest.json' if kind==tarfile.LNKTYPE else ''; new.addfile(m)
                self.archive.write_bytes(alt.read_bytes()); alt.unlink()
                with self.assertRaises((ValueError,tarfile.TarError,OSError)): self.unpack()
                self.assertFalse((self.parent/'extracted').exists()); self.assertFalse((self.parent/'outside').exists()); self.archive.write_bytes(original)

    def test_tar_modified_regular_file(self):
        self.seal(); alt=self.parent/'alt.tar.gz'
        import io
        with tarfile.open(self.archive,'r:gz') as old,tarfile.open(alt,'w:gz') as new:
            for m in old:
                src=old.extractfile(m) if m.isfile() else None
                if m.name=='evidence/make.log': src=io.BytesIO(b'x'*m.size)
                new.addfile(m,src)
        self.archive.write_bytes(alt.read_bytes())
        with self.assertRaisesRegex(ValueError,'Inventory mismatch'): self.unpack()

    def test_tar_wrong_declared_size_rejected_early(self):
        self.seal(); alt=self.parent/'alt-size.tar.gz'
        import io
        with tarfile.open(self.archive,'r:gz') as old,tarfile.open(alt,'w:gz') as new:
            for m in old:
                src=old.extractfile(m) if m.isfile() else None
                if m.name=='evidence/make.log':
                    data=src.read(); src=io.BytesIO(data+b'X'); m.size=len(data)+1
                new.addfile(m,src)
        self.archive.write_bytes(alt.read_bytes())
        with self.assertRaisesRegex(ValueError,'Tar regular file mismatch'):
            self.unpack()

    def test_tar_missing_entry(self):
        self.seal(); alt=self.parent/'alt.tar.gz'
        with tarfile.open(self.archive,'r:gz') as old,tarfile.open(alt,'w:gz') as new:
            for m in old:
                if m.name=='evidence/make.log': continue
                new.addfile(m,old.extractfile(m) if m.isfile() else None)
        self.archive.write_bytes(alt.read_bytes())
        with self.assertRaisesRegex(ValueError,'Incomplete tar'): self.unpack()

    def test_tar_invalid_mode(self):
        self.seal(); alt=self.parent/'alt.tar.gz'
        with tarfile.open(self.archive,'r:gz') as old,tarfile.open(alt,'w:gz') as new:
            for m in old:
                if m.name=='evidence/make.log': m.mode=0o4777
                new.addfile(m,old.extractfile(m) if m.isfile() else None)
        self.archive.write_bytes(alt.read_bytes())
        with self.assertRaisesRegex(ValueError,'Tar mode mismatch'): self.unpack()

    def test_ci_context_wrong_sha_event_ref_workspace(self):
        self.assertEqual(collector.ci_context(self.repo,self.env),self.context)
        push=dict(self.env,GITHUB_EVENT_NAME='push')
        self.assertEqual(collector.ci_context(self.repo,push),self.context)
        with self.assertRaises(ValueError): collector.ci_context(self.repo,dict(push,GITHUB_REF='refs/heads/main'))
        for key,value in [('GITHUB_SHA','f'*40),('GITHUB_EVENT_NAME','schedule'),('GITHUB_REF','refs/pull/1/merge'),('GHE_QUALIFICATION','none'),('GHE_EXPECTED_SHA','e'*40),('GITHUB_WORKSPACE','/tmp')]:
            with self.subTest(key=key),self.assertRaises(ValueError): collector.ci_context(self.repo,dict(self.env,**{key:value}))

    def test_capture_real_metadata(self):
        data=collector.environment()
        self.assertEqual(data['os-release.txt'],Path('/etc/os-release').read_text()); self.assertEqual(data['architecture.txt'],subprocess.check_output(['dpkg','--print-architecture'],text=True))
        rows=data['debian-packages.txt'].splitlines(); self.assertGreater(len(rows),100); self.assertTrue(any(x.startswith('git\t') for x in rows))
        self.assertEqual(len(rows),len(set(rows)))

    def producer(self):
        # Fixture deliberately uses synthetic package versions. Real environment capture tested separately.
        names=('os-release.txt','uname.txt','architecture.txt','debian-packages.txt')
        metadata={name:(self.root/'evidence'/name).read_text() for name in names}
        for name in names: (self.root/'evidence'/name).unlink()
        (self.root/'run-context.json').unlink()
        out=self.parent/'output'
        with patch.object(collector,'environment',return_value=metadata):
            result=collector.execute(self.repo,self.root,out,self.env)
        self.assertEqual(result['integrity'],'PASS'); self.assertEqual(result['release'],'NOT_QUALIFIED')
        return out

    def test_producer_separate_verifier(self):
        out=self.producer(); self.assertEqual(verify_download(self.repo,out,self.env)['symlinks'],14)
        for key,value in [('GITHUB_RUN_ID','1234'),('GITHUB_RUN_ATTEMPT','2'),('GITHUB_SHA','f'*40)]:
            with self.subTest(key=key),self.assertRaises(ValueError): verify_download(self.repo,out,dict(self.env,**{key:value}))
        write(out/'verification.json',{'integrity':'PASS'})
        with self.assertRaisesRegex(ValueError,'disagree'): verify_download(self.repo,out,self.env)

    def test_verifier_cli_separate_process(self):
        out=self.producer()
        base=Path(__file__).resolve().parents[1]
        cmd=[sys.executable,'-m','qualification.evidence.verify_ci','--repo',str(self.repo),'--source',str(out)]
        proc=subprocess.run(cmd,cwd=base,env={**os.environ,**self.env},capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stdout+proc.stderr)
        self.assertEqual(json.loads(proc.stdout)['integrity'],'PASS')
        proc=subprocess.run(cmd,cwd=base,env={**os.environ,**self.env,'GITHUB_RUN_ATTEMPT':'2'},capture_output=True,text=True)
        self.assertEqual(proc.returncode,1,proc.stdout+proc.stderr)
        self.assertEqual(json.loads(proc.stdout)['integrity'],'FAIL')

    def test_archive_extra_bytes_detected_by_independent_report(self):
        out=self.producer()
        archive=out/'evidence.tar.gz'
        with archive.open('ab') as stream: stream.write(b'unexpected tail')
        with self.assertRaises((ValueError,tarfile.TarError,OSError)):
            verify_download(self.repo,out,self.env)

    def test_producer_fails_closed_cleanup(self):
        names=('os-release.txt','uname.txt','architecture.txt','debian-packages.txt')
        metadata={name:(self.root/'evidence'/name).read_text() for name in names}
        for name in names: (self.root/'evidence'/name).unlink()
        (self.root/'run-context.json').unlink(); self.f.library.unlink()
        out=self.parent/'output'
        with patch.object(collector,'environment',return_value=metadata),self.assertRaises((ValueError,OSError)):
            collector.execute(self.repo,self.root,out,self.env)
        self.assertFalse(out.exists())

    def test_large_stage_fixture(self):
        # Exercise 1,038 staged regular files, matching the prior observed scale;
        # generated contents are not the real build and grant no release approval.
        for stage,name,target in [('stage-native','native-files.sha256',98),('stage-client','client-files.sha256',940)]:
            items=inventory(self.root,('stage-native',)); current=sum(p.startswith(stage+'/') and m['type']=='file' for p,m in items.items())
            for i in range(target-current): write(self.root/stage/'synthetic'/f'{i:04}.dat','fixture\n')
            items=inventory(self.root,('stage-native',)); write(self.root/'evidence'/name,''.join(f"{m['sha256']}  work/{p}\n" for p,m in sorted(items.items()) if p.startswith(stage+'/') and m['type']=='file'))
        out=self.producer(); result=verify_download(self.repo,out,self.env)
        manifest=load(out/'manifest.json'); self.assertEqual(sum(m['type']=='file' and p.startswith(('stage-native/','stage-client/')) for p,m in manifest['items'].items()),1038)
        self.assertEqual(result['symlinks'],14)

if __name__=='__main__': unittest.main()
