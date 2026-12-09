"""Independent inventory of executed Maven/Surefire and browser test results.

Only consumes normal test-report files produced by a trusted isolated build.
A clean checkout, successful Maven exit and separate verification are still
required. No result can be inferred from BUILD SUCCESS alone.
"""
import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path
from ..evidence.integrity import canonical_path, require, raise_walk_error
from ..evidence.limits import read_text, Budget

MAX_REPORT = 16 * 1024**2
MAX_REPORTS = 5000
MAX_CASES = 100000
MAX_REPORT_BYTES = 128 * 1024**2
SUMMARY = re.compile(r'\bTOTAL:\s*(\d+)\s+SUCCESS\b')
EXECUTED = re.compile(r'\bExecuted\s+(\d+)\s+of\s+(\d+)\s+SUCCESS\b')
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def browser_count(log):
    text=ANSI.sub('',read_text(log,32*1024**2,errors='replace'))
    require(re.search(r'^\[INFO\]\s+BUILD SUCCESS\s*$',text,re.M), 'Maven build success missing')
    marker=re.findall(r'^\[INFO\]\s+--- [^\r\n]*:karma \(run-tests\) @ guacamole-common-js ---\s*$',text,re.M)
    require(len(marker)==1, 'Missing or duplicate Guacamole browser test phase')
    phase=text.split(marker[0],1)[1]
    phase=re.split(r'^\[INFO\]\s+--- ',phase,maxsplit=1,flags=re.M)[0]
    totals=SUMMARY.findall(phase)
    executed=[a for a,b in EXECUTED.findall(phase) if a==b]
    # Match the final browser success summary rather than individual progress
    # lines. Explicit ambiguity fails closed; the CI baseline must confirm the
    # actual Karma output shape before this can be accepted.
    values={int(v) for v in totals} if totals else {int(v) for v in executed}
    require(len(values)==1 and 0<next(iter(values))<=MAX_CASES, 'Missing or ambiguous browser success total')
    if totals and executed:require(set(map(int,executed))==values, 'Browser test totals disagree')
    return next(iter(values))


def junit(path):
    content=read_text(path,MAX_REPORT)
    require(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)',content,re.I), 'XML DTD/entity declarations prohibited')
    try:root=ET.fromstring(content)
    except ET.ParseError as exc:raise ValueError('Malformed JUnit XML') from exc
    require(root.tag=='testsuite','Unexpected JUnit report root')
    for key in ('tests','failures','errors','skipped'):
        require(re.fullmatch(r'\d{1,6}',root.get(key,'')) is not None, 'Invalid JUnit counter: '+key)
    count=int(root.attrib['tests'])
    require(0<count<=MAX_CASES and all(int(root.attrib[k])==0 for k in ('failures','errors','skipped')), 'JUnit tests missing, failed or skipped')
    cases=[]
    for case in root.findall('testcase'):
        require(not any(case.find(tag) is not None for tag in ('failure','error','skipped','flakyFailure','flakyError','rerunFailure','rerunError')), 'Failed, skipped or flaky JUnit case')
        pair=[case.get('classname'),case.get('name')]
        require(all(type(s) is str and 0<len(s)<=4096 and not any(ord(c)<32 for c in s) for s in pair),'Invalid JUnit case identity')
        cases.append(tuple(pair))
    require(len(cases)==count and len(set(cases))==count, 'JUnit case count/identity mismatch')
    return sorted(cases)


def paths(client):
    require(client.is_dir() and not client.is_symlink(),'Missing client test source tree')
    reports=[];budget=Budget();visited=0
    for parent,dirs,files in os.walk(client,followlinks=False,onerror=raise_walk_error):
        visited+=1;require(visited<=50_000,'Client test directory budget exceeded')
        directory=Path(parent)
        if directory.name=='target':
            dirs[:]=sorted(n for n in dirs if n in ('surefire-reports','failsafe-reports'))
            require(not any((directory/n).is_symlink() for n in dirs),'Linked JUnit report directory')
            continue
        if directory.name not in ('surefire-reports','failsafe-reports') or directory.parent.name!='target':
            dirs[:]=sorted(n for n in dirs if n not in ('.git','node_modules','node') and not (directory/n).is_symlink())
            continue
        dirs[:]=[]
        for name in sorted(files):
            if not (name.startswith('TEST-') and name.endswith('.xml')):continue
            path=directory/name
            rel=canonical_path(path.relative_to(client).as_posix())
            before=path.lstat()
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve().is_relative_to(client.resolve()) and not any((client/p).is_symlink() for p in path.relative_to(client).parents if p!=Path('.')), 'Unsafe JUnit report')
            require(before.st_size<=MAX_REPORT,'Oversized JUnit report')
            budget.add(before.st_size);reports.append(rel)
            require(len(reports)<=MAX_REPORTS and budget.bytes<=MAX_REPORT_BYTES,'JUnit report budget exceeded')
    require(bool(reports),'No executed Java test reports')
    return reports


def inspect(client,log):
    suites={};cases=0
    for name in paths(client):
        suite=junit(client/name);cases+=len(suite)
        require(cases<=MAX_CASES,'JUnit case budget exceeded')
        suites[name]=[list(row) for row in suite]
    return {'java_cases':cases,'browser_cases':browser_count(log),'suites':suites}


def equivalent(baseline,candidate,mode):
    require(mode in ('self-check','feature','patch'),'Invalid client comparison mode')
    if mode=='self-check':return baseline==candidate
    return (candidate['browser_cases']>=baseline['browser_cases'] and
            all(set(map(tuple,rows))<=set(map(tuple,candidate['suites'].get(name,[]))) for name,rows in baseline['suites'].items()))
