"""Conservative static comparison of verified role evidence; not release approval."""
import argparse
import json
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path
from ..evidence.integrity import inventory, load, require, canonical_path
from ..evidence.limits import MAX_BYTES, MAX_ENTRIES, read_text
from ..evidence.policy import NATIVE_EXECUTABLES, CORE_FILES, LIBDIR, LIBRARIES
from . import runner, sealed, probe, gate, java_api, client_tests


def command(*args):
    p=subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,
                     text=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    require(len(p.stdout)<=32*1024**2,'Tool output too large')
    return p.stdout


def elf_info(path):
    # Never execute candidate code or use ldd on untrusted ELF files.
    header=command('readelf','-W','-h',str(path));program=command('readelf','-W','-l',str(path))
    dynamic=command('readelf','-W','-d',str(path));symbols=command('readelf','-W','--dyn-syms',str(path))
    kind=re.search(r'^\s*Type:\s+(\S+)',header,re.M)
    require(kind is not None,'Missing ELF type')
    exports={};undefined=set()
    for line in symbols.splitlines():
        parts=line.split(maxsplit=7)
        if len(parts)<8 or not re.fullmatch(r'\d+:',parts[0]):continue
        _,_,size,typ,bind,visibility,index,name=parts
        name=name.split()[0]
        if index=='UND':undefined.add(name);continue
        if bind not in ('GLOBAL','WEAK','UNIQUE') or visibility not in ('DEFAULT','PROTECTED'):continue
        # Function size can change without ABI impact; object/TLS size cannot.
        exports[name]={'type':typ,'binding':bind,'visibility':visibility,
                       'size':int(size) if typ in ('OBJECT','TLS') else None}
    stack=[x.split() for x in program.splitlines() if x.strip().startswith('GNU_STACK')]
    require(len(stack)==1,'Missing or ambiguous GNU_STACK')
    # readelf -W prints flags as RWE or RW in one column.
    flags=''.join(stack[0][6:-1]); require(bool(flags) and set(flags)<=set('RWE'),'Invalid GNU_STACK flags')
    loads=[x for x in program.splitlines() if x.strip().startswith('LOAD ')]
    require(bool(loads),'Missing ELF load segments')
    return {'type':kind.group(1),'soname':re.findall(r'\(SONAME\).*?\[([^]]+)\]',dynamic),
            'needed':sorted(re.findall(r'\(NEEDED\).*?\[([^]]+)\]',dynamic)),
            'rpath':re.findall(r'\((?:RPATH|RUNPATH)\).*?\[([^]]+)\]',dynamic),
            'exports':exports,'nx':'E' not in flags,'relro':bool(re.search(r'^\s*GNU_RELRO\s',program,re.M)),
            'bind_now':bool(re.search(r'\(BIND_NOW\)|\(FLAGS(?:_1)?\).*\b(?:BIND_NOW|NOW)\b',dynamic)),
            'pie':bool(re.search(r'\(FLAGS_1\).*\bPIE\b',dynamic)),
            'no_wx_load':all(not ('W' in ''.join(x.split()[6:-1]) and 'E' in ''.join(x.split()[6:-1])) for x in loads),
            'no_textrel':not bool(re.search(r'\(TEXTREL\)|\(FLAGS\).*\bTEXTREL\b',dynamic)),
            'stack_protector':'__stack_chk_fail' in {x.split('@')[0] for x in undefined},
            'fortify_symbols':sorted(x for x in undefined if re.fullmatch(r'__\w+_chk(?:@.*)?',x))}


def java_api_target(name):
    return name == 'stage-client/guacamole.war' or name.startswith('stage-client/extensions/guacamole-')


def guacamole_nested(name):
    return name.rsplit('/', 1)[-1].startswith('guacamole-')


def archive_index(path):
    # Structural WAR/JAR contract; not a Java API or behavioral equivalence claim.
    with zipfile.ZipFile(path) as z:
        members=z.infolist();require(0<len(members)<=MAX_ENTRIES,'Invalid archive member count')
        total=0;names=set();classes=set()
        for entry in members:
            name=entry.filename.rstrip('/') if entry.is_dir() else entry.filename
            canonical_path(name)
            require(name not in names and not (entry.flag_bits&1),'Duplicate/encrypted ZIP member')
            names.add(name);total+=entry.file_size
            require(total<=MAX_BYTES and not stat.S_ISLNK(entry.external_attr>>16),'Unsafe/oversized ZIP')
            if name.endswith('.class'):classes.add(name)
        require(z.testzip() is None,'ZIP CRC failure')
        return {'entries':sorted(names),'classes':sorted(classes)}


def scan(root):
    items=inventory(root,('stage-native',));elf={};archives={};headers={}
    for name,item in sorted(items.items()):
        if item['type']!='file':continue
        path=root/name
        if name.startswith('stage-native/'):
            with path.open('rb') as f: magic=f.read(4)
            if magic==b'\x7fELF':elf[name]=elf_info(path)
            elif name.startswith('stage-native/usr/local/include/') and name.endswith('.h'):headers[name]=item['sha256']
        if name.startswith('stage-client/') and path.suffix in ('.war','.jar'):
            archives[name]=archive_index(path)
            if java_api_target(name):
                archives[name]['api']=java_api.archive_api(path, guacamole_nested)
    expected_libraries={LIBDIR+name+'.so.'+version for name,version in LIBRARIES.items()} | {p for p in CORE_FILES if p.startswith('stage-native/') and p.endswith('.so')}
    require(set(NATIVE_EXECUTABLES)<=elf.keys() and expected_libraries<=elf.keys(), 'Expected native ELF missing')
    require(all(elf[p]['type']=='EXEC' or (elf[p]['type']=='DYN' and elf[p]['pie']) for p in NATIVE_EXECUTABLES), 'Invalid native executable ELF type')
    require(all(elf[p]['type']=='DYN' and not elf[p]['pie'] for p in expected_libraries), 'Invalid native library ELF type')
    require(bool(headers) and 'stage-client/guacamole.war' in archives and bool(archives['stage-client/guacamole.war']['api']),'Incomplete static analysis input')
    stage={k:v for k,v in items.items() if k.startswith(('stage-native/','stage-client/'))}
    return {'elf':elf,'archives':archives,'headers':headers,'stage':stage}


def compare(base,candidate):
    b,c=base,candidate
    removed=sorted(b['elf'].keys()-c['elf'].keys());abi=[];hardening=[];java=[]
    elf_added=sorted(c['elf'].keys()-b['elf'].keys());symbols_added=[];java_added=[]
    for name in sorted(b['elf'].keys() & c['elf'].keys()):
        old,new=b['elf'][name],c['elf'][name]
        for key in ('type','soname','needed','rpath'):
            if old[key]!=new[key]:abi.append({'file':name,'field':key,'before':old[key],'after':new[key]})
        for symbol,value in old['exports'].items():
            if new['exports'].get(symbol)!=value:abi.append({'file':name,'symbol':symbol,'before':value,'after':new['exports'].get(symbol)})
        for symbol in sorted(new['exports'].keys()-old['exports'].keys()):
            symbols_added.append({'file':name,'symbol':symbol})
        lost_fortify=sorted(set(old['fortify_symbols'])-set(new['fortify_symbols']))
        if lost_fortify:hardening.append({'file':name,'lost_fortify_symbols':lost_fortify})
        for flag in ('nx','relro','bind_now','pie','stack_protector','no_wx_load','no_textrel'):
            if old[flag] and not new[flag]:hardening.append({'file':name,'lost':flag})
        for flag in ('nx','no_wx_load','no_textrel'):
            if not new[flag]:hardening.append({'file':name,'missing':flag})
        if new['rpath']!=old['rpath']:hardening.append({'file':name,'rpath_changed':True})
    for name in c['elf'].keys()-b['elf'].keys():
        for flag in ('nx','no_wx_load','no_textrel'):
            if not c['elf'][name][flag]:hardening.append({'file':name,'missing':flag})
    for name in sorted(c['archives'].keys()-b['archives'].keys()):
        java_added.append({'archive':name,'added':True})
    for name in sorted(b['archives']):
        if name not in c['archives']:java.append({'archive':name,'removed':True});continue
        lost=sorted(set(b['archives'][name]['classes'])-set(c['archives'][name]['classes']))
        lost_entries=sorted(set(b['archives'][name]['entries'])-set(c['archives'][name]['entries']))
        if lost or lost_entries:java.append({'archive':name,'removed_classes':lost,'removed_entries':lost_entries})
        added=sorted(set(c['archives'][name]['entries'])-set(b['archives'][name]['entries']))
        if added:java_added.append({'archive':name,'added_entries':added})
        if 'api' in b['archives'][name] or 'api' in c['archives'][name]:
            require('api' in b['archives'][name] and 'api' in c['archives'][name], 'Missing Java API scan')
            api_delta, api_added=java_api.regressions(b['archives'][name]['api'],c['archives'][name]['api'])
            if api_delta:java.append({'archive':name,'api_changes':api_delta})
            if api_added:java_added.append({'archive':name,'api_additions':api_added})
    header_changes=sorted(k for k in b['headers'].keys()|c['headers'].keys() if b['headers'].get(k)!=c['headers'].get(k))
    stage_removed=sorted(b['stage'].keys()-c['stage'].keys());stage_added=sorted(c['stage'].keys()-b['stage'].keys())
    stage_changed=sorted(k for k in b['stage'].keys()&c['stage'].keys() if b['stage'][k]!=c['stage'][k])
    stage_metadata_changed=sorted(k for k in b['stage'].keys()&c['stage'].keys()
        if isinstance(b['stage'][k],dict) and isinstance(c['stage'][k],dict) and
        any(b['stage'][k].get(field)!=c['stage'][k].get(field) for field in ('type','mode','target')))
    return {'elf_added':elf_added,'symbols_added':symbols_added,'java_structure_added':java_added,
            'stage_metadata_changed':stage_metadata_changed,'elf_removed':removed,'abi_changes':abi,'elf_hardening_regressions':hardening,
            'java_structure_changes':java,'header_changes':header_changes,'stage_removed':stage_removed,
            'stage_added':stage_added,'stage_changed':stage_changed}


def normalize_toolchain_text(text):
    """Preserve diagnostics; normalize the volatile PID of one observed Firefox warning."""
    text=re.sub(r'\x1b\[[0-9;]*m','',text)
    text=re.sub(r'^\[[0-9]+\](?= Sandbox: CanCreateUserNamespace\(\) clone\(\) failure: EPERM$)', '[pid]', text, flags=re.M)
    return '\n'.join(x for x in text.splitlines() if not x.startswith(('build_user=','build_uid=','build_gid=')))


def client_toolchain_identity(text):
    """Separate the observed Maven host kernel build/flavor from tool identity.

    Retain the kernel release base, OS, architecture, family and diagnostics.
    Only a single exact Linux amd64 Maven OS line is eligible for normalization.
    Unknown or ambiguous formats remain strict. Raw host versions are reported.
    """
    normalized=normalize_toolchain_text(text)
    pattern=re.compile(r'^OS name: "linux", version: "([0-9]+\.[0-9]+\.[0-9]+)-([0-9]+-(?:aws|azure))", arch: "amd64", family: "unix"$',re.M)
    matches=list(pattern.finditer(normalized))
    versions=[match.group(1)+'-'+match.group(2) for match in matches]
    if len(matches)==1:
        normalized=pattern.sub(r'OS name: "linux", version: "\1-[runner-build]", arch: "amd64", family: "unix"',normalized)
    return normalized,versions


def run(repo,downloads,output):
    require(os.environ.get('GITHUB_JOB')=='compare-pair','Unexpected verifier job')
    pair,_,_,_,validated=runner.inputs(repo)
    with tempfile.TemporaryDirectory(prefix='ghe-compare-') as tmp:
        root=Path(tmp);results={};scans={};contexts={}
        for role in ('baseline','candidate'):
            context=runner.ci_context(repo,role,os.environ);contexts[role]=context
            results[role]=sealed.open_verified(downloads/role,root/role,context)
            scans[role]=scan(root/role)
        b,c=root/'baseline',root/'candidate'
        # Same installed OS packages, Maven dependency bytes, selected toolchain text
        # Normalize nonsemantic build identity, ANSI formatting and the Firefox warning PID.
        def tool(path):
            return normalize_toolchain_text(read_text(path))
        files=('debian-packages.txt','architecture.txt','os-release.txt','native-toolchain.txt')
        differences=[name for name in files if tool(b/'evidence'/name)!=tool(c/'evidence'/name)]
        base_client,base_kernel=client_toolchain_identity(read_text(b/'evidence/client-toolchain.txt'))
        candidate_client,candidate_kernel=client_toolchain_identity(read_text(c/'evidence/client-toolchain.txt'))
        if base_client!=candidate_client:differences.append('client-toolchain.txt')
        if load(b/'maven-dependencies.json')!=load(c/'maven-dependencies.json'):differences.append('maven-dependencies.json')
        delta=compare(scans['baseline'],scans['candidate'])
        delta['header_digests']={name:[scans['baseline']['headers'].get(name),scans['candidate']['headers'].get(name)]
                                 for name in delta['header_changes']}
        delta['header_unreviewed']=gate.unreviewed_headers(pair['mode'],contexts,delta)
        # Binary hashes may differ for non-reproducible outputs; do not imply equivalence.
        structural_regressions=any(delta[k] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','header_unreviewed','stage_removed','stage_metadata_changed'))
        self_mismatch=pair['mode']=='self-check' and (any(delta[k] for k in ('stage_added','elf_added','symbols_added','java_structure_added')) or results['baseline']['suites']!=results['candidate']['suites'])
        baseline_probe=load(b/'evidence/parser-probe.json');candidate_probe=load(c/'evidence/parser-probe.json')
        client_equal=client_tests.equivalent(results['baseline']['client_tests'],results['candidate']['client_tests'],pair['mode'])
        parser_equal=probe.compare(baseline_probe,candidate_probe)
        timing=probe.timing(baseline_probe,candidate_probe)
        status='PASS' if not differences and not structural_regressions and not self_mismatch and parser_equal and client_equal else 'FAIL'
        report={'schema':1,'pair_id':validated['pair_id'],'mode':pair['mode'],'status':status,
                'scope':'Role integrity, toolchain/dependency equivalence, parser differential and static ABI/ELF/archive regression only',
                'release_status':'NOT_QUALIFIED','contexts':contexts,'verified_roles':results,
                'dependency_differences':differences,'runner_kernel':{'baseline':base_kernel,'candidate':candidate_kernel,'scope':'host build/flavor telemetry; not runtime equivalence'},'delta':delta,'parser_equal':parser_equal,'client_tests_equal':client_equal,'parser_timing':timing,
                'unqualified':['full_behavioral_differential','full_memory_safety','full_abi_api','runtime','protocols','performance','dependency_vulnerabilities','signed_provenance','release_gate']}
        report['release_gate']=gate.assess(load(repo/'qualification/policies/controls.json'),report)
        sealed.write(output,report)
        return status=='PASS'


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--repo',type=Path,default=runner.ROOT);p.add_argument('--downloads',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    return 0 if run(a.repo.resolve(),a.downloads.resolve(),a.out.absolute()) else 1

if __name__=='__main__':raise SystemExit(main())
