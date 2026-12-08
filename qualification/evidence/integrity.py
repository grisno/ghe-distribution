#!/usr/bin/env python3
"""Local candidate: integrity of a quiescent evidence tree; not authenticity or release approval."""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

if __package__:
    from .limits import Budget, MAX_JSON_BYTES, read_text
    from .policy import PINS, metadata, link_policy, CORE_FILES, runtime_minimum
else:
    from limits import Budget, MAX_JSON_BYTES, read_text
    from policy import PINS, metadata, link_policy, CORE_FILES, runtime_minimum


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def raise_walk_error(error):
    """Propagate filesystem traversal errors instead of skipping entries."""
    raise error


def reject_nonfinite(value):
    """Reject non-standard JSON constants, including NaN and infinities."""
    raise ValueError(value)


def load(path):
    require(path.is_file() and not path.is_symlink(), f"Invalid JSON file: {path}")
    return json.loads(read_text(path, MAX_JSON_BYTES), object_pairs_hook=unique,
                      parse_constant=reject_nonfinite)


def canonical_path(path):
    require(isinstance(path, str) and path and '\\' not in path and
            not any(ord(c) < 32 or ord(c) == 127 for c in path), 'Invalid path')
    p = PurePosixPath(path)
    require(not p.is_absolute() and p.as_posix() == path and
            all(c not in ('.', '..') for c in path.split('/')), f'Noncanonical path: {path}')
    return path


def fingerprint(path, before):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    def key(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(stream.fileno())
        require(stat.S_ISREG(first.st_mode) and key(first) == key(before), f'File changed: {path}')
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
        require(key(os.fstat(stream.fileno())) == key(first), f'File changed during read: {path}')
    require(key(path.lstat()) == key(before), f'File replaced: {path}')
    return h.hexdigest()


def inventory(root, link_roots):
    require(not root.is_symlink(), 'Evidence root is a symlink')
    root = root.resolve(strict=True)
    require(root.is_dir(), 'Evidence root is not a directory')
    result = {}
    pending = {}
    budget = Budget()
    for parent, directories, files in os.walk(root, followlinks=False, onerror=raise_walk_error):
        for name in sorted(directories + files):
            path = Path(parent) / name
            rel = canonical_path(path.relative_to(root).as_posix())
            before = path.lstat()
            budget.add(before.st_size if stat.S_ISREG(before.st_mode) else 0)
            item = {'mode': stat.S_IMODE(before.st_mode)}
            require(item['mode'] <= 0o777, f'Special mode rejected: {rel}')
            if stat.S_ISLNK(before.st_mode):
                allowed = [root / prefix for prefix in link_roots if rel.startswith(prefix + '/')]
                require(len(allowed) == 1, f'Symlink outside permitted subtree: {rel}')
                target = os.readlink(path)
                require(target and not PurePosixPath(target).is_absolute(), f'Absolute/empty link: {rel}')
                require('\\' not in target and not any(ord(c) < 32 or ord(c) == 127 for c in target), f'Invalid link: {rel}')
                resolved = path.resolve(strict=True)
                require(resolved.is_relative_to(allowed[0]) and resolved.is_file(), f'Link escapes subtree or not a regular file: {rel}')
                item.update(type='symlink', target=target)
            elif stat.S_ISREG(before.st_mode):
                require(before.st_nlink == 1, f'Hardlink rejected: {rel}')
                item.update(type='file', bytes=before.st_size)
                pending[rel] = (path, before)
            elif stat.S_ISDIR(before.st_mode):
                item.update(type='directory')
            else:
                raise ValueError(f'Special file rejected: {rel}')
            result[rel] = item
    for rel, (path, before) in pending.items():
        result[rel]['sha256'] = fingerprint(path, before)
    return result


def validate_context(c):
    require(type(c) is dict and set(c) == {'schema','repository','distribution_commit','run_id','run_attempt','target','server','client'}, 'Invalid context fields')
    require(type(c['schema']) is int and c['schema'] == 1, 'Invalid context schema')
    require(c['repository'] == 'grisno/ghe-distribution', 'Unexpected distribution repository')
    require(c['target'] == {'os':'debian','os_version':'13','architecture':'amd64','guacamole_version':'1.6.1'}, 'Unexpected target')
    for k in ('run_id', 'run_attempt'):
        require(type(c[k]) is int and c[k] > 0, f'Invalid {k}')
    sha = lambda x: isinstance(x, str) and re.fullmatch('[0-9a-f]{40}', x) and x != '0'*40
    require(sha(c['distribution_commit']), 'Invalid distribution commit')
    for part in ('server','client'):
        s = c[part]
        require(type(s) is dict and set(s) == {'repository','branch','commit','tree'}, f'Invalid {part} fields')
        require(s['repository'] == 'grisno/guacamole-' + part and s['branch'] == 'ghe/staging/1.6.1', f'Unexpected {part} source')
        require(sha(s['commit']) and sha(s['tree']), f'Invalid {part} commit/tree')
        require((s['commit'],s['tree']) == PINS[part], f'Unexpected baseline pin: {part}')
    return c


SUITES = ('libguac/tests/test_libguac', 'common/tests/test_common',
          'common-ssh/tests/test_common_ssh', 'terminal/tests/test_terminal',
          'protocols/kubernetes/tests/test_kubernetes', 'protocols/rdp/tests/test_rdp')
EXPECTED_COUNTS = (86,15,8,5,6,11)
CONTROLS = {
    'QUAL-001': ('effective-manifest.json',),
    'QUAL-002': tuple('evidence/'+n for n in ('autoreconf.log','configure.log','make.log','make-install-stage.log','maven-client-build.log')) + ('stage-native/usr/local/sbin/guacd','stage-client/guacamole.war'),
    'QUAL-003': ('evidence/make-check.log',) + tuple('sources/server/src/'+s+ext for s in SUITES for ext in ('.trs','.log')),
}
L1_REQUIRED = {'evidence/qualification-l1.json','evidence/native-toolchain.txt','evidence/client-toolchain.txt'} | {p for files in CONTROLS.values() for p in files}
SOURCE_DIAGNOSTICS = {'sources/server/config.log'} | {'sources/server/src/'+s.rsplit('/',1)[0]+'/test-suite.log' for s in SUITES}
REQUIRED = L1_REQUIRED | SOURCE_DIAGNOSTICS | CORE_FILES | {'evidence/client-output.env'} | {'run-context.json','evidence/os-release.txt','evidence/debian-packages.txt','evidence/uname.txt','evidence/architecture.txt','evidence/server-source.env','evidence/client-source.env','evidence/effective-manifest.json','evidence/native-files.sha256','evidence/client-files.sha256'}
LINK_ROOTS = ('stage-native',)


def require_files(items, required):
    for path in sorted(required):
        item = items.get(path, {})
        require(item.get('type') == 'file' and item.get('bytes', 0) > 0, f'Missing/empty required evidence: {path}')


def validate_l1(root, items, expected):
    # Also supports retrospective validation of legacy artifacts without granting full integrity approval.
    require_files(items, L1_REQUIRED)
    manifest = load(root/'effective-manifest.json')
    require(manifest['target'] == expected['target'], 'Effective target mismatch')
    require(manifest['build']['run_id'] == str(expected['run_id']), 'Effective run ID mismatch')
    for part in ('server','client'):
        require(all(manifest[part][k] == v for k,v in expected[part].items()), f'Effective {part} mismatch')
    report = load(root/'evidence/qualification-l1.json')
    require(type(report['schema']) is int and report['schema'] == 1 and report['profile'] == 'baseline_l1' and report['baseline'] == '1.6.1' and report['status'] == 'PASS' and report['release_status'] == 'NOT_QUALIFIED', 'Unexpected L1 report')
    require(set(report['results']) == {f'QUAL-{n:03}' for n in range(1,15)}, 'Incomplete control catalog')
    for control, refs in CONTROLS.items():
        record = report['results'][control]
        require(record['status'] == 'PASS', f'Failed {control}')
        seen = set()
        for ref in record['evidence']:
            path = canonical_path(ref['path'])
            require(path not in seen, f'Duplicate evidence reference: {path}')
            seen.add(path)
            item = items.get(path, {})
            require(type(ref['bytes']) is int and item.get('type') == 'file' and item.get('bytes',0) > 0 and item['bytes'] == ref['bytes'] and item['sha256'] == ref['sha256'], f'Report digest mismatch: {path}')
        require(seen == set(refs), f'Evidence set mismatch: {control}')
    for control in set(report['results']) - set(CONTROLS):
        require(report['results'][control]['status'] == 'PENDING' and report['results'][control]['evidence'] == [], f'Unexpected approval: {control}')
    for part in ('server','client'):
        require(report['results']['QUAL-001']['sources'][part] == expected[part], f'Report {part} source mismatch')
    for suite,count in zip(SUITES,EXPECTED_COUNTS):
        data = read_text(root/('sources/server/src/'+suite+'.trs'))
        results = re.findall(r'^:test-result:[ \t]+(\S+)[ \t]*$',data,re.M)
        overall = re.findall(r'^:global-test-result:[ \t]+(\S+)[ \t]*$',data,re.M)
        require(results == ['PASS']*count and overall == ['PASS'], f'Suite count/status mismatch: {suite}')
    require(report['results']['QUAL-003']['cases'] == sum(EXPECTED_COUNTS) and report['results']['QUAL-003']['suites'] == len(SUITES), 'Report test totals mismatch')


def validate_stage(root, items, stage, list_name):
    seen = {}
    for line in read_text(root/'evidence'/list_name).splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  work/(.+)', line)
        require(match is not None, f'Invalid checksum row: {list_name}')
        digest, path = match.groups()
        canonical_path(path)
        require(path.startswith(stage+'/') and path not in seen, f'Invalid/duplicate stage path: {path}')
        seen[path] = digest
    actual = {p: m['sha256'] for p,m in items.items() if p.startswith(stage+'/') and m['type']=='file'}
    require(bool(seen) and seen == actual, f'Staged file list mismatch: {stage}; declared={len(seen)}, actual={len(actual)}')


def validate_bundle(root, items, expected):
    require_files(items, REQUIRED)
    require(validate_context(load(root/'run-context.json')) == expected, 'Run context mismatch')
    validate_l1(root, items, expected)
    manifest=load(root/'effective-manifest.json')
    require(manifest['build'].get('channel')=='official' and manifest['build'].get('mode')=='pinned-manifest', 'Invalid build mode')
    metadata(root, expected)
    link_policy(items)
    runtime_minimum(items)
    require(items['effective-manifest.json']['sha256'] == items['evidence/effective-manifest.json']['sha256'], 'Effective manifest copies differ')
    validate_stage(root, items, 'stage-native', 'native-files.sha256')
    validate_stage(root, items, 'stage-client', 'client-files.sha256')


def outside(root, path):
    require(not path.resolve().is_relative_to(root.resolve(strict=True)), 'Manifest/context must be outside evidence tree')


def record(root, manifest, expected):
    outside(root, manifest)
    expected = validate_context(expected)
    items = inventory(root, LINK_ROOTS)
    validate_bundle(root, items, expected)
    with manifest.open('x', encoding='utf-8') as f:
        json.dump({'schema':1,'context':expected,'items':items}, f, sort_keys=True, indent=2)
        f.write('\n')


def verify(root, manifest, expected):
    outside(root, manifest)
    expected = validate_context(expected)
    old = load(manifest)
    require(type(old) is dict and set(old) == {'schema','context','items'} and type(old['schema']) is int and old['schema'] == 1, 'Invalid manifest schema')
    require(validate_context(old['context']) == expected, 'Manifest run/source mismatch')
    items = inventory(root, LINK_ROOTS)
    require(type(old['items']) is dict, 'Invalid inventory')
    for item in old['items'].values():
        require(type(item) is dict and type(item.get('mode')) is int, 'Invalid inventory item')
        if item.get('type') == 'file':
            require(type(item.get('bytes')) is int, 'Invalid file size')
    for path in old['items']:
        canonical_path(path)
    a,b = old['items'],items
    delta = {'added': sorted(b.keys()-a.keys()), 'removed': sorted(a.keys()-b.keys()), 'changed': sorted(k for k in a.keys() & b.keys() if a[k]!=b[k])}
    require(not any(delta.values()), 'Inventory mismatch: '+json.dumps(delta,sort_keys=True))
    validate_bundle(root, items, expected)
    return {'integrity':'PASS','release':'NOT_QUALIFIED','files':sum(x['type']=='file' for x in items.values()),'symlinks':sum(x['type']=='symlink' for x in items.values()), 'native_cases':sum(EXPECTED_COUNTS), 'native_suites':len(SUITES), 'stage_files':{stage:sum(p.startswith(stage+'/') and m['type']=='file' for p,m in items.items()) for stage in ('stage-native','stage-client')},'context':expected}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('record','verify')); p.add_argument('root',type=Path); p.add_argument('manifest',type=Path); p.add_argument('--expected-context',required=True,type=Path)
    a=p.parse_args()
    try:
        outside(a.root,a.expected_context)
        context=load(a.expected_context)
        if a.action=='record':
            record(a.root,a.manifest,context)
            print('Manifest recorded; release NOT_QUALIFIED')
        else:
            print(json.dumps(verify(a.root,a.manifest,context),sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as e:
        print(json.dumps({'integrity':'FAIL','release':'NOT_QUALIFIED','reason':str(e)}))
        return 1

if __name__=='__main__':
    raise SystemExit(main())
