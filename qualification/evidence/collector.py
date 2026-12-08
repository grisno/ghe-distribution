"""Collect, seal, transport and reverify the actual L1 work products in explicit baseline CI."""
import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .integrity import (CONTROLS, SOURCE_DIAGNOSTICS, LINK_ROOTS, inventory, load, record, require,
                        validate_context, validate_bundle, raise_walk_error)
from .transport import pack, unpack_verify
from .limits import Budget, MAX_TEXT_BYTES, read_text


def command(*args):
    return subprocess.check_output(args, text=True, timeout=60, env={**os.environ,'LC_ALL':'C'})


def ci_context(repo, env):
    event, ref_name = env.get('GITHUB_EVENT_NAME'), env.get('GITHUB_REF')
    manual = event == 'workflow_dispatch' and ref_name in ('refs/heads/main','refs/heads/ghe/feature/qualification-framework')
    bootstrap = event == 'push' and ref_name == 'refs/heads/ghe/feature/qualification-framework'
    require(env.get('GHE_QUALIFICATION')=='baseline' and (manual or bootstrap), 'Only explicit baseline qualification supported')
    require(env.get('GHE_EXPECTED_SHA')==env.get('GITHUB_SHA'), 'Requested distribution commit mismatch')
    require(repo.resolve() == Path(env.get('GITHUB_WORKSPACE','/nonexistent')).resolve(), 'Repository is not the CI workspace')
    require((repo/'.git').is_dir() and not (repo/'.git').is_symlink(), 'Invalid CI checkout metadata')
    # Only the known actions/checkout workspace is trusted here. The scoped
    # exception is not persisted and does not change Git ownership policy globally.
    sha=command('git','-c','safe.directory='+str(repo.resolve()),'-C',str(repo),'rev-parse','--verify','HEAD').strip()
    require(sha==env.get('GITHUB_SHA'), 'Actual checkout differs from GITHUB_SHA')
    manifest=load(repo/'qualification/baseline/1.6.1.json')
    context={'schema':1,'repository':env.get('GITHUB_REPOSITORY'), 'distribution_commit':sha,
             'run_id':int(env['GITHUB_RUN_ID']),'run_attempt':int(env['GITHUB_RUN_ATTEMPT']),
             'target':manifest['target']}
    for component in ('server','client'):
        context[component]={k:manifest[component][k] for k in ('repository','branch','commit','tree')}
    return validate_context(context)


def environment():
    packages=[]
    for line in command('dpkg-query','-W','-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\n').splitlines():
        status,name,version=line.split('\t')
        if len(status)==3 and status[1:]=='i ':
            packages.append(name+'\t'+version+'\n')
    return {'os-release.txt':read_text(Path('/etc/os-release').resolve()),
            'uname.txt':command('uname','-a'),
            'architecture.txt':command('dpkg','--print-architecture'),
            'debian-packages.txt':''.join(sorted(packages))}


def collect(work, bundle, context, env_metadata):
    require(not work.is_symlink() and work.is_dir(), 'Invalid work directory')
    require(not bundle.resolve().is_relative_to(work.resolve()), 'Bundle must be outside work')
    budget = Budget()
    # Account for the entire selected input before copying any file.
    for dirname in ('evidence','stage-native','stage-client'):
        src=work/dirname
        # Validate before copying, including link/hardlink policy and regular files.
        require(src.is_dir() and not src.is_symlink(), 'Invalid source: '+dirname)
        budget.add(0)
        # The complete bundle enforces the exact native link topology after copying.
        for parent,dirs,files in os.walk(src,followlinks=False,onerror=raise_walk_error):
            for name in dirs+files:
                path=Path(parent)/name
                info=path.lstat()
                mode=info.st_mode
                budget.add(info.st_size if stat.S_ISREG(mode) else 0)
                if path.is_symlink():
                    require(dirname=='stage-native' and path.resolve(strict=True).is_relative_to(src.resolve()) and path.resolve().is_file(), 'Invalid source link: '+str(path))
                else:
                    require(path.is_dir() or (path.is_file() and path.stat().st_nlink==1), 'Invalid source entry: '+str(path))
                    require(mode & 0o7000 == 0, 'Special source mode')
    selected = ['effective-manifest.json', *[p for p in CONTROLS['QUAL-003'] if p.startswith('sources/')], *sorted(SOURCE_DIAGNOSTICS)]
    parents = {p for name in selected for p in Path(name).parents if p != Path('.')}
    for parent in parents:
        budget.add(0)
    for name in selected:
        src=work/name
        require(src.is_file() and not src.is_symlink() and src.stat().st_nlink==1 and src.resolve().is_relative_to(work.resolve()), 'Invalid evidence source: '+name)
        budget.add(src.stat().st_size)
    require(set(env_metadata)=={'os-release.txt','uname.txt','architecture.txt','debian-packages.txt'}, 'Incomplete environment capture')
    for name,content in env_metadata.items():
        require(name in ('os-release.txt','uname.txt','architecture.txt','debian-packages.txt'),'Unexpected metadata name')
        size = len(content.encode('utf-8'))
        require(size <= MAX_TEXT_BYTES, 'Oversized environment metadata: '+name)
        budget.add(size)
    context_text = json.dumps(context,sort_keys=True,indent=2)+'\n'
    budget.add(len(context_text.encode('utf-8')))
    bundle.mkdir(mode=0o700)
    for dirname in ('evidence','stage-native','stage-client'):
        shutil.copytree(work/dirname,bundle/dirname,symlinks=True,copy_function=shutil.copy2)
    for name in selected:
        dest=bundle/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(work/name,dest)
    for name,content in env_metadata.items():
        with (bundle/'evidence'/name).open('x',encoding='utf-8') as f: f.write(content)
    with (bundle/'run-context.json').open('x',encoding='utf-8') as f:
        f.write(context_text)
    validate_bundle(bundle,inventory(bundle,LINK_ROOTS),context)


def execute(repo,work,out,env):
    require(not out.exists() and not out.is_symlink(), 'Output already exists')
    require(not out.resolve().is_relative_to(work.resolve()), 'Output inside work')
    require(not work.resolve().is_relative_to(out.resolve()), 'Work inside output')
    context=ci_context(repo,env)
    out.mkdir(mode=0o700,parents=False)
    try:
        with tempfile.TemporaryDirectory(prefix='ghe-evidence-',dir=out.parent) as temp:
            temp=Path(temp); bundle=temp/'bundle'; extracted=temp/'extracted'
            collect(work,bundle,context,environment())
            manifest=out/'manifest.json'; archive=out/'evidence.tar.gz'
            record(bundle,manifest,context)
            pack(bundle,archive,manifest,context)
            result=unpack_verify(archive,extracted,manifest,context)
            (out/'expected-context.json').write_text(json.dumps(context,indent=2,sort_keys=True)+'\n')
            (out/'verification.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
            return result
    except BaseException:
        shutil.rmtree(out)
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,required=True); p.add_argument('--work',type=Path,required=True); p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    try:
        result=execute(a.repo.absolute(),a.work.absolute(),a.out.absolute(),os.environ)
        print(json.dumps(result,sort_keys=True)); return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,tarfile.TarError,subprocess.SubprocessError) as exc:
        print(json.dumps({'integrity':'FAIL','release':'NOT_QUALIFIED','reason':str(exc)})); return 1


if __name__=='__main__': raise SystemExit(main())
