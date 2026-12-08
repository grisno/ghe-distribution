"""Run the reviewed build contract in distinct trusted CI jobs; never publish."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .pair import (COMPONENTS, ENVIRONMENT, STEPS, SHA1, extract_steps, select_role,
                   validate_pair, valid_hash)
from ..evidence.integrity import load, require, raise_walk_error
from ..evidence.limits import read_text, Budget

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'qualification/comparison'
# Legacy CLI uses absolute evidence imports; make the package root explicit.
sys.path.insert(0, str(ROOT / "qualification"))


def inputs(repo=ROOT):
    folder = repo/'qualification/comparison'
    pair = load(folder/'pair.json')
    ref = load(repo/'qualification/baseline/1.6.1.json')
    contract = load(folder/'build-contract.json')
    workflow = read_text(folder/'reference-build.yml.txt', 1024*1024).encode()
    result = validate_pair(pair, ref, contract, workflow)
    return pair, ref, contract, workflow, result


def ci_context(repo, role, env):
    pair, ref, contract, workflow, result = inputs(repo)
    require(role in ('baseline','candidate'), 'Invalid role')
    sha = env.get('GITHUB_SHA')
    event, ref_name = env.get('GITHUB_EVENT_NAME'), env.get('GITHUB_REF')
    manual = event == 'workflow_dispatch' and ref_name in ('refs/heads/main','refs/heads/ghe/feature/qualification-framework')
    bootstrap = event == 'push' and ref_name == 'refs/heads/ghe/feature/qualification-framework'
    require(env.get('GHE_QUALIFICATION') == 'pair' and (manual or bootstrap), 'Not explicit pair qualification')
    require(env.get('GITHUB_REPOSITORY') == 'grisno/ghe-distribution', 'Unexpected CI repository/ref')
    require(valid_hash(sha, SHA1) and sha == env.get('GHE_EXPECTED_SHA'), 'Requested distribution commit mismatch')
    require(repo.resolve() == Path(env.get('GITHUB_WORKSPACE','/nonexistent')).resolve(), 'Unexpected workspace')
    require((repo/'.git').is_dir() and not (repo/'.git').is_symlink(), 'Invalid CI checkout metadata')
    actual = subprocess.check_output(['git','-c','safe.directory='+str(repo.resolve()),'-C',str(repo),'rev-parse','HEAD'], text=True, timeout=30).strip()
    require(actual == sha, 'Distribution checkout differs from request')
    run, attempt = int(env['GITHUB_RUN_ID']), int(env['GITHUB_RUN_ATTEMPT'])
    require(run > 0 and attempt > 0, 'Invalid CI run')
    selected = select_role(pair,ref,contract,workflow,role)
    return {'schema':1,'repository':env['GITHUB_REPOSITORY'],'distribution_commit':sha,
            'run_id':run,'run_attempt':attempt,'role':role,'pair_id':result['pair_id'],
            'mode':result['mode'],'build_contract':pair['build_contract'],'container':contract['container'],
            'target':selected['target'],'server':selected['server'],'client':selected['client']}


def verify_sources(work, pair, role):
    # Import the existing owner-aware Git and evidence routines without changing L1.
    import build_report as report
    selected = pair[role]
    result = report.source_identity(work, {'target':pair['target'],**selected})
    for component in COMPONENTS:
        path = work/'sources'/component
        # Detect gitlinks even when a malicious/incorrect source omits .gitmodules.
        rows = report.git(path, 'ls-tree', '-r', 'HEAD').splitlines()
        require(not any(row.startswith('160000 ') for row in rows), 'Gitlinks not allowed: '+component)
        pin = selected[component]
        report.git(path, 'merge-base','--is-ancestor',pin['commit'],'refs/remotes/origin/'+pin['branch'])
        if pin != pair['baseline'][component]:
            report.git(path, 'merge-base','--is-ancestor',pair['baseline'][component]['commit'],pin['commit'])
    return result


def maven_inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'Missing Maven repository')
    items={}; budget=Budget()
    for parent,dirs,files in os.walk(root,followlinks=False,onerror=raise_walk_error):
        for name in sorted(dirs+files):
            path=Path(parent)/name
            require(not path.is_symlink(), 'Maven cache symlink')
            if path.is_dir(): budget.add(0); continue
            require(path.is_file() and path.stat().st_nlink==1, 'Invalid Maven cache file')
            budget.add(path.stat().st_size)
            if path.suffix not in ('.jar','.pom','.war','.zip','.aar'): continue
            with path.open('rb') as f: items[path.relative_to(root).as_posix()]=hashlib.file_digest(f,'sha256').hexdigest()
    require(bool(items), 'No Maven dependencies captured')
    return items


def build(repo, role, output):
    from . import sealed, probe
    import build_report as report
    from ..evidence.collector import environment
    context = ci_context(repo,role,os.environ)
    pair, ref, contract, workflow, _ = inputs(repo)
    require(os.environ.get('GITHUB_JOB') == 'pair-build', 'Unexpected producer job')
    require(os.environ.get('GHE_CONTAINER') == contract['container'], 'Container contract mismatch')
    require(not output.exists() and not output.is_symlink(), 'Output already exists')
    env={**os.environ,**ENVIRONMENT,'GITHUB_REF_TYPE':'branch'}
    # The independent CI job has its own HOME and cache. No shared cache action is used.
    cache=Path('/github/home/.m2')
    require(not cache.exists() or (cache.is_dir() and not cache.is_symlink() and not any(cache.iterdir())), 'Maven cache is not clean')
    with tempfile.TemporaryDirectory(prefix='ghe-pair-',dir=repo) as tmp:
        directory=Path(tmp); directory.chmod(0o755)
        (directory/'release-manifest.json').write_text(json.dumps(select_role(pair,ref,contract,workflow,role))+'\n')
        shutil.copyfile(repo/'branch-map.json',directory/'branch-map.json')
        # Limit the compatibility exception to this exact disposable client checkout.
        env.update(GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory',
                   GIT_CONFIG_VALUE_0=str(directory/'work/sources/client'))
        steps=extract_steps(workflow)
        for name in STEPS:
            print('PAIR BUILD:',role,name,flush=True)
            subprocess.run(['bash','-e','-o','pipefail','-c',steps[name]],cwd=directory,env=env,check=True,timeout=3600)
        work=directory/'work'
        verify_sources(work,pair,role)
        report.build_validation(work)
        report.native_tests(work)
        probe_result=probe.run(work/'sources/server',repo/'qualification/comparison/probes/parser.c')
        sealed.write(work/'evidence/parser-probe.json',probe_result)
        verify_sources(work,pair,role)
        sealed.collect(work,output,context,environment(),maven_inventory(cache/'repository'))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,default=ROOT);p.add_argument('--role',required=True,choices=('baseline','candidate'))
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    build(a.repo.resolve(),a.role,a.output.absolute())


if __name__=='__main__': main()
