"""Role-bound, independently verified transport without weakening pinned L1 policy."""
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from ..evidence.integrity import (inventory, load, require, require_files, validate_stage,
                                  outside, SUITES, EXPECTED_COUNTS, raise_walk_error)
from ..evidence.policy import metadata, link_policy, runtime_minimum
from ..evidence.transport import pack, unpack_verify
from ..evidence.limits import Budget, read_text
from . import probe, client_tests

LINKS=('stage-native',)
META={'os-release.txt','uname.txt','architecture.txt','debian-packages.txt'}
LOGS={'autoreconf.log','configure.log','make.log','make-install-stage.log','maven-client-build.log',
      'make-check.log','native-toolchain.txt','client-toolchain.txt','client-output.env','server-source.env',
      'client-source.env','parser-probe.json','native-files.sha256','client-files.sha256','effective-manifest.json'}


def write(path,value):
    with path.open('x',encoding='utf-8') as f: json.dump(value,f,sort_keys=True,indent=2);f.write('\n')


def validate(root,items,context):
    require_files(items,{'run-context.json','effective-manifest.json','maven-dependencies.json',
                         *('evidence/'+n for n in META|LOGS)})
    require(load(root/'run-context.json')==context,'Role context mismatch')
    manifest=load(root/'effective-manifest.json')
    require(manifest['target']==context['target'] and manifest['release']=='ghe-comparison-'+context['role']+'-'+context['pair_id'],'Role manifest mismatch')
    require(manifest['build']=={'channel':'official','mode':'pinned-manifest','run_id':str(context['run_id'])},'Unexpected role build mode')
    for part in ('server','client'):
        require(manifest[part]==context[part], 'Role source mismatch')
    require(items['effective-manifest.json']['sha256']==items['evidence/effective-manifest.json']['sha256'],'Role manifest copies differ')
    metadata(root,context)
    # Keep baseline's minimum files and exact symlinks for 1.6.1 feature builds;
    # any approved ABI topology change requires an explicit future policy revision.
    runtime_minimum(items);link_policy(items)
    validate_stage(root,items,'stage-native','native-files.sha256')
    validate_stage(root,items,'stage-client','client-files.sha256')
    # Full role-specific probe contract is verified again during comparison.
    probe_data=load(root/'evidence/parser-probe.json')
    probe.compare(probe_data,probe_data)
    maven=load(root/'maven-dependencies.json')
    require(type(maven) is dict and 0<len(maven)<=50000 and all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in maven.values()),'Invalid Maven inventory')
    for name in maven:
        from ..evidence.integrity import canonical_path
        canonical_path(name)
    require('BUILD SUCCESS' in re.sub(r'\x1b\[[0-9;]*m','',read_text(root/'evidence/maven-client-build.log',errors='replace')),'Maven success missing')
    client_result=client_tests.inspect(root/'sources/client',root/'evidence/maven-client-build.log')
    suites={}
    for name in sorted(items):
        if not name.startswith('sources/server/') or not name.endswith('.trs'): continue
        require_files(items,{name,name[:-4]+'.log'})
        data=read_text(root/name)
        results=re.findall(r'^:test-result:[ \t]+(\S+)[ \t]*$',data,re.M)
        overall=re.findall(r'^:global-test-result:[ \t]+(\S+)[ \t]*$',data,re.M)
        require(bool(results) and all(x=='PASS' for x in results) and overall==['PASS'],'Failed native suite: '+name)
        suites[name]=len(results)
    for suite,count in zip(SUITES,EXPECTED_COUNTS):
        name='sources/server/src/'+suite+'.trs'
        actual=suites.get(name,0)
        require(actual>=count if context['mode'] in ('feature','patch') and context['role']=='candidate' else actual==count,'Missing/changed required native suite: '+name)
    if context['role']=='baseline' or context['mode']=='self-check':
        require(len(suites)==len(SUITES),'Unexpected baseline suite inventory')
    return suites,client_result


def verify(root,manifest,expected):
    outside(root,manifest)
    data=load(manifest)
    require(type(data) is dict and set(data)=={'schema','context','items'} and type(data['schema']) is int and data['schema']==1 and data['context']==expected,'Invalid role manifest')
    items=inventory(root,LINKS)
    require(data['items']==items,'Role inventory mismatch')
    suites,client_result=validate(root,items,expected)
    return {'integrity':'PASS','release':'NOT_QUALIFIED','context':expected,'suites':suites,'client_tests':client_result,'files':sum(x['type']=='file' for x in items.values())}


def collect(work,out,context,env,maven):
    require(not out.exists() and not out.is_symlink() and not out.resolve().is_relative_to(work.resolve()),'Invalid role output')
    require(set(env)==META,'Incomplete environment metadata')
    # Budget the actual selected payload before copying. The existing inventory
    # rejects hardlinks, specials and unsafe modes; links in native are checked
    # against the complete role tree again before sealing.
    budget=Budget()
    selected=[]
    for dirname in ('stage-native','stage-client','evidence'):
        path=work/dirname
        require(path.is_dir() and not path.is_symlink(),'Missing stage/evidence')
        for parent,dirs,files in os.walk(path,followlinks=False,onerror=raise_walk_error):
            for name in dirs+files:
                p=Path(parent)/name
                require(p.is_symlink() or p.is_dir() or p.is_file(),'Invalid stage file')
                if p.is_symlink():
                    require(dirname=='stage-native' and p.resolve(strict=True).is_relative_to(path.resolve()) and p.resolve().is_file(),'Invalid stage symlink')
                elif p.is_file(): require(p.stat().st_nlink==1,'Hardlink rejected')
                budget.add(p.stat().st_size if p.is_file() and not p.is_symlink() else 0)
    selected.append(work/'effective-manifest.json')
    for p in (work/'sources/server').rglob('*.trs'):
        selected.extend([p,p.with_suffix('.log')])
    client=work/'sources/client'
    selected.extend(client/name for name in client_tests.paths(client))
    for p in selected:
        require(p.is_file() and not p.is_symlink() and p.stat().st_nlink==1 and p.resolve().is_relative_to(work.resolve()),'Invalid selected evidence')
        budget.add(p.stat().st_size)
    out.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(prefix='ghe-role-',dir=out.parent) as tmp:
            root=Path(tmp)/'role';root.mkdir()
            for dirname in ('stage-native','stage-client','evidence'):
                shutil.copytree(work/dirname,root/dirname,symlinks=True)
            for p in selected:
                dest=root/p.relative_to(work);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
            for name,content in env.items():
                with (root/'evidence'/name).open('x',encoding='utf-8') as f:f.write(content)
            write(root/'run-context.json',context);write(root/'maven-dependencies.json',maven)
            items=inventory(root,LINKS);validate(root,items,context)
            manifest=out/'manifest.json';archive=out/'evidence.tar.gz'
            write(manifest,{'schema':1,'context':context,'items':items})
            pack(root,archive,manifest,context,verify_fn=verify)
            result=unpack_verify(archive,Path(tmp)/'extracted',manifest,context,verify_fn=verify)
            write(out/'verification.json',result)
            return result
    except BaseException:
        shutil.rmtree(out);raise


def open_verified(source,dest,context):
    require(source.is_dir() and not source.is_symlink(),'Invalid role download')
    require({p.name for p in source.iterdir()}=={'manifest.json','evidence.tar.gz','verification.json'},'Unexpected role download inventory')
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_nlink==1 for p in source.iterdir()),'Invalid role download member')
    result=unpack_verify(source/'evidence.tar.gz',dest,source/'manifest.json',context,verify_fn=verify)
    require(load(source/'verification.json')==result,'Role producer/verifier disagreement')
    return result
