import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from evidence.integrity import (CONTROLS, EXPECTED_COUNTS, REQUIRED, SUITES,
                                inventory, load, record, require_files, verify)
from evidence.policy import LINKS, LIBDIR, PACKAGES, NATIVE_EXECUTABLES


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data,str) else json.dumps(data),encoding='utf-8')


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.root = self.parent/'work'; self.root.mkdir()
        self.manifest = self.parent/'manifest.json'
        self.context = {'schema':1,'repository':'grisno/ghe-distribution','distribution_commit':'a6272fb67d20b23beaa56c46b659371f9829d1ce','run_id':47717631011,'run_attempt':1,
                        'target':{'guacamole_version':'1.6.1','os':'debian','os_version':'13','architecture':'amd64'}}
        for part,commit,tree in [('server','59fa92bfc8bd6df4f0392fe99dfc78b0a0457cc7','d2d9ae6db2e56f927614d3f6b5a3c158d354cb1b'),('client','84a1acea9f99f849d7e6ad95a3218d385b36c55a','68e05aa1e0665b89045e0fc2f3960c1ae5162409')]:
            self.context[part]={'repository':'grisno/guacamole-'+part,'branch':'ghe/staging/1.6.1','commit':commit,'tree':tree}
        for path in REQUIRED: write(self.root/path,'synthetic fixture\n')
        write(self.root/'run-context.json',self.context)
        write(self.root/'effective-manifest.json',{'target':self.context['target'],'server':self.context['server'],'client':self.context['client'],'build':{'run_id':str(self.context['run_id']),'channel':'official','mode':'pinned-manifest'}})
        for s,n in zip(SUITES,EXPECTED_COUNTS):
            write(self.root/('sources/server/src/'+s+'.trs'), ':test-result: PASS\n'*n+':global-test-result: PASS\n')
        self.library=self.root/'stage-native/usr/local/lib/libguac.so.25.1.0'
        write(self.library,'synthetic binary')
        self.link=self.library.parent/'libguac.so.25'
        for path,target in LINKS.items():
            write(self.root/(LIBDIR+target),'synthetic library')
            (self.root/path).symlink_to(target)
        for path in NATIVE_EXECUTABLES: (self.root/path).chmod(0o755)
        write(self.root/'evidence/native-toolchain.txt','freerdp_major=3\nfreerdp_version=3.15.0\ncppflags=-Wno-error=deprecated-declarations\ngcc (Debian 14.2.0-19) 14.2.0\nGNU Make 4.4.1\n')
        write(self.root/'evidence/client-toolchain.txt','openjdk version "21.0.13.1"\njavac 21.0.13.1\nApache Maven 3.9.9\nMozilla Firefox 153.8.0esr\nbuild_user=ghe-build\nbuild_uid=1001\nbuild_gid=1001\n')
        write(self.root/'evidence/client-output.env','war=guacamole-1.6.1.war\n')
        write(self.root/'evidence/os-release.txt','ID=debian\nVERSION_ID="13"\n')
        write(self.root/'evidence/architecture.txt','amd64\n')
        write(self.root/'evidence/uname.txt','Linux fixture 6.12 x86_64 GNU/Linux\n')
        write(self.root/'evidence/debian-packages.txt',''.join(n+'\t1.0\n' for n in sorted(PACKAGES)))
        for part in ('server','client'):
            data=dict(self.context[part],branch_head=self.context[part]['commit'])
            write(self.root/'evidence'/(part+'-source.env'),''.join(k+'='+v+'\n' for k,v in data.items()))
        (self.root/'evidence/effective-manifest.json').write_bytes((self.root/'effective-manifest.json').read_bytes())
        items=inventory(self.root,('stage-native',))
        for stage, name in [('stage-native','native-files.sha256'),('stage-client','client-files.sha256')]:
            write(self.root/'evidence'/name, ''.join(f"{m['sha256']}  work/{p}\n" for p,m in sorted(items.items()) if p.startswith(stage+'/') and m['type']=='file'))
        items=inventory(self.root,('stage-native',))
        results={f'QUAL-{n:03}':{'status':'PENDING','evidence':[]} for n in range(1,15)}
        for c,paths in CONTROLS.items():
            results[c]={'status':'PASS','evidence':[{'path':p,'bytes':items[p]['bytes'],'sha256':items[p]['sha256']} for p in paths]}
        results['QUAL-001']['sources']={p:self.context[p] for p in ('server','client')}
        results['QUAL-003'].update(cases=131,suites=6)
        self.report={'schema':1,'profile':'baseline_l1','baseline':'1.6.1','status':'PASS','release_status':'NOT_QUALIFIED','results':results}
        self.report_path=self.root/'evidence/qualification-l1.json'; write(self.report_path,self.report)

    def seal(self): record(self.root,self.manifest,self.context)
    def check(self): return verify(self.root,self.manifest,self.context)
    def reject_record(self):
        with self.assertRaises((ValueError,OSError,RuntimeError,KeyError,TypeError)): self.seal()
    def reject_verify(self):
        with self.assertRaises((ValueError,OSError,RuntimeError,KeyError,TypeError)): self.check()

    def test_roundtrip(self):
        self.seal(); self.assertEqual(self.check()['integrity'],'PASS'); self.assertEqual(self.check()['release'],'NOT_QUALIFIED'); self.assertEqual(self.check()['symlinks'],14)
    def test_determinism(self):
        self.seal(); second=self.parent/'second.json'; record(self.root,second,self.context); self.assertEqual(self.manifest.read_bytes(),second.read_bytes())
    def test_mutated_file(self):
        self.seal(); self.library.write_text('mutated'); self.reject_verify()
    def test_deleted_file(self):
        self.seal(); (self.root/'evidence/configure.log').unlink(); self.reject_verify()
    def test_added_file(self):
        self.seal(); write(self.root/'extra','unexpected'); self.reject_verify()
    def test_added_directory(self):
        self.seal(); (self.root/'extra').mkdir(); self.reject_verify()
    def test_mode_changed(self):
        self.seal(); self.library.chmod(0o600); self.reject_verify()
    def test_retargeted_link(self):
        self.seal(); self.link.unlink(); self.link.symlink_to('../sbin/guacd'); self.reject_verify()
    def test_missing_required_at_collection(self):
        (self.root/'evidence/make.log').unlink(); self.reject_record()
    def test_empty_required(self):
        (self.root/'evidence/make.log').write_bytes(b''); self.reject_record()
    def test_absolute_link(self):
        self.link.unlink(); self.link.symlink_to(self.library); self.reject_record()
    def test_escaping_link(self):
        self.link.unlink(); self.link.symlink_to('../../../..'+'/run-context.json'); self.reject_record()
    def test_dangling_link(self):
        self.link.unlink(); self.link.symlink_to('absent'); self.reject_record()
    def test_link_cycle(self):
        self.link.unlink(); self.link.symlink_to(self.link.name); self.reject_record()
    def test_directory_link(self):
        self.link.unlink(); self.link.symlink_to('.',target_is_directory=True); self.reject_record()
    def test_unapproved_link(self):
        (self.root/'evidence/link').symlink_to('make.log'); self.reject_record()
    def test_hardlink(self):
        os.link(self.library,self.library.parent/'hard'); self.reject_record()
    def test_hardlink_guard_direct(self):
        os.link(self.library, self.library.parent/'hard')
        with self.assertRaisesRegex(ValueError, 'Hardlink rejected'):
            inventory(self.root, ('stage-native',))

    def test_required_file_nonempty_guard_direct(self):
        with self.assertRaisesRegex(ValueError, 'Missing/empty required evidence'):
            require_files({'required': {'type': 'file', 'bytes': 0}}, ('required',))

    def test_fifo(self):
        os.mkfifo(self.root/'fifo'); self.reject_record()
    def test_invalid_filename(self):
        write(self.root/'line\nbreak','bad'); self.reject_record()
    def test_duplicate_json_keys(self):
        self.seal(); self.manifest.write_text('{"schema":1,"schema":1}'); self.reject_verify()
    def test_duplicate_reference(self):
        r=self.report['results']['QUAL-002']['evidence']; r.append(r[0]); write(self.report_path,self.report); self.reject_record()
    def test_missing_reference(self):
        self.report['results']['QUAL-002']['evidence'].pop(); write(self.report_path,self.report); self.reject_record()
    def test_wrong_report_hash(self):
        self.report['results']['QUAL-002']['evidence'][0]['sha256']='0'*64; write(self.report_path,self.report); self.reject_record()
    def test_incomplete_manifest(self):
        self.seal(); m=load(self.manifest); m['items'].pop('evidence/make.log'); write(self.manifest,m); self.reject_verify()
    def test_wrong_manifest_hash(self):
        self.seal(); m=load(self.manifest); m['items']['evidence/make.log']['sha256']='f'*64; write(self.manifest,m); self.reject_verify()
    def test_canonical_path_rejects_absolute_backslash_and_control(self):
        from evidence.integrity import canonical_path
        for value in ('/absolute', 'dir\\file', 'dir/\nfile', 'dir/\x7ffile'):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                canonical_path(value)

    def test_wrong_repository_context(self):
        self.context['repository']='other/repository'
        write(self.root/'run-context.json', self.context)
        self.reject_record()

    def test_context_policy_direct(self):
        from evidence.integrity import validate_context
        mutations = (
            ('repository', lambda c: c.__setitem__('repository', 'other/repository')),
            ('run_id_bool', lambda c: c.__setitem__('run_id', True)),
            ('server_branch', lambda c: c['server'].__setitem__('branch', 'ghe/main')),
            ('server_commit', lambda c: c['server'].__setitem__('commit', 'f'*40)),
            ('client_tree', lambda c: c['client'].__setitem__('tree', 'f'*40)),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                candidate = copy.deepcopy(self.context)
                mutate(candidate)
                with self.assertRaises(ValueError):
                    validate_context(candidate)

    def test_path_traversal_manifest(self):
        self.seal(); m=load(self.manifest); m['items']['../outside']={}; write(self.manifest,m); self.reject_verify()
    def test_path_traversal_report(self):
        self.report['results']['QUAL-002']['evidence'][0]['path']='../outside'; write(self.report_path,self.report); self.reject_record()
    def test_wrong_run(self):
        self.seal(); self.context['run_id']+=1; self.reject_verify()
    def test_wrong_attempt(self):
        self.seal(); self.context['run_attempt']+=1; self.reject_verify()
    def test_wrong_distribution_commit(self):
        self.seal(); self.context['distribution_commit']='f'*40; self.reject_verify()
    def test_wrong_source_commit(self):
        m=load(self.root/'effective-manifest.json'); m['server']['commit']='f'*40; write(self.root/'effective-manifest.json',m); self.reject_record()
    def test_wrong_tree(self):
        self.seal(); self.context['client']['tree']='f'*40; self.reject_verify()
    def test_wrong_target(self):
        self.context['target']['architecture']='arm64'; self.reject_record()
    def test_wrong_suite_count(self):
        p='sources/server/src/'+SUITES[0]+'.trs'; write(self.root/p,':test-result: PASS\n:global-test-result: PASS\n'); item=inventory(self.root,('stage-native',))[p]
        ref=next(x for x in self.report['results']['QUAL-003']['evidence'] if x['path']==p); ref.update(bytes=item['bytes'],sha256=item['sha256']); write(self.report_path,self.report); self.reject_record()
    def test_fail_in_suite(self):
        p='sources/server/src/'+SUITES[0]+'.trs'; write(self.root/p,':test-result: FAIL\n'+':test-result: PASS\n'*85+':global-test-result: FAIL\n'); item=inventory(self.root,('stage-native',))[p]
        ref=next(x for x in self.report['results']['QUAL-003']['evidence'] if x['path']==p); ref.update(bytes=item['bytes'],sha256=item['sha256']); write(self.report_path,self.report); self.reject_record()
    def test_release_approval_rejected(self):
        self.report['release_status']='QUALIFIED'; write(self.report_path,self.report); self.reject_record()
    def test_pending_control_cannot_pass(self):
        self.report['results']['QUAL-004']['status']='PASS'; write(self.report_path,self.report); self.reject_record()
    def test_stage_missing_before_collection(self):
        self.library.unlink(); self.link.unlink(); self.reject_record()
    def test_stage_added_before_collection(self):
        write(self.root/'stage-client/new.jar','new'); self.reject_record()
    def test_stage_digest_mismatch_before_collection(self):
        self.library.write_text('mutated'); self.reject_record()
    def test_duplicate_stage_entry(self):
        p=self.root/'evidence/native-files.sha256'; p.write_text(p.read_text()*2); self.reject_record()
    def test_different_manifest_copy(self):
        (self.root/'evidence/effective-manifest.json').write_text('{}'); self.reject_record()
    def test_no_self_manifest(self):
        self.manifest=self.root/'manifest.json'; self.reject_record()
    def test_no_overwrite(self):
        self.seal(); original=self.manifest.read_bytes(); self.reject_record(); self.assertEqual(original,self.manifest.read_bytes())
    def test_cli_exit_codes(self):
        self.seal(); context=self.parent/'context.json'; write(context,self.context)
        script=Path(__file__).parent/'evidence/integrity.py'; cmd=[sys.executable,str(script),'verify',str(self.root),str(self.manifest),'--expected-context',str(context)]
        p=subprocess.run(cmd,capture_output=True,text=True); self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        self.library.write_text('bad'); p=subprocess.run(cmd,capture_output=True,text=True); self.assertEqual(p.returncode,1); self.assertEqual(json.loads(p.stdout)['integrity'],'FAIL')
    @unittest.skipUnless(os.geteuid()==0,'root required for real UID change')
    def test_unreadable_file(self):
        self.seal(); self.parent.chmod(0o755); self.library.chmod(0o000)
        context=self.parent/'context.json'; write(context,self.context)
        script=Path(__file__).parent/'evidence/integrity.py'; cmd=['runuser','-u','nobody','--',sys.executable,str(script),'verify',str(self.root),str(self.manifest),'--expected-context',str(context)]
        p=subprocess.run(cmd,capture_output=True,text=True); self.assertEqual(p.returncode,1,p.stdout+p.stderr); self.assertIn('Permission denied',p.stdout)

if __name__=='__main__': unittest.main()
