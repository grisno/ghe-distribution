"""Run the real role parser under ASan/UBSan; no full-app coverage claim."""
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from ..evidence.integrity import require

CASES_PER_SHARD=10_000_000
SHARDS=5
FIELDS={'shard','cases','valid','invalid','valid_pass','known_boundary_rejections','invalid_accept','failures','sha256'}


def validate(rows, cases=CASES_PER_SHARD, shards=SHARDS):
    require(type(rows) is list and len(rows)==shards,'Incomplete parser campaign')
    for shard,row in enumerate(rows):
        require(type(row) is dict and set(row)==FIELDS,'Invalid parser result fields')
        require(all(type(row[k]) is int and row[k]>=0 for k in FIELDS-{'sha256'}),'Invalid parser counters')
        require(row['shard']==shard and row['cases']==cases,'Parser shard identity/count mismatch')
        valid=sum((cases+4-t)//5 for t in (0,1,4))
        require(row['valid']==valid and row['invalid']==cases-valid,'Parser class count mismatch')
        require(row['valid_pass']+row['known_boundary_rejections']==valid and row['failures']==0,'Parser oracle failure')
        require(row['known_boundary_rejections'] <= (cases+1000)//1005 and row['invalid_accept']<=row['invalid'],'Invalid parser outcome counts')
        require(type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}',row['sha256']) is not None,'Invalid parser fingerprint')
    return rows


def run(server, probe_source, *, cases=CASES_PER_SHARD, shards=SHARDS):
    require(type(cases) is int and 0<cases<=CASES_PER_SHARD and type(shards) is int and 0<shards<=SHARDS,'Invalid campaign size')
    lib=server/'src/libguac'; require(lib.is_dir(),'Missing actual libguac source')
    with tempfile.TemporaryDirectory(prefix='ghe-parser-') as tmp:
        tmp=Path(tmp);config=tmp/'config.h';config.write_text('#define HAVE_LIBPTHREAD 1\n');exe=tmp/'probe'
        cmd=['clang','-O2','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-ffunction-sections','-fdata-sections','-include',str(config),'-I'+str(lib),str(probe_source),*[str(lib/(n+'.c')) for n in ('parser','mem','error','unicode')],'-Wl,--gc-sections','-pthread','-lcrypto','-o',str(exe)]
        subprocess.run(cmd,check=True,timeout=180)
        rows=[];elapsed=[]
        for shard in range(shards):
            start=time.monotonic()
            result=subprocess.run([str(exe),str(cases),str(shard)],capture_output=True,check=True,timeout=900,text=True,
                                  env={'PATH':'/usr/bin:/bin','LC_ALL':'C','ASAN_OPTIONS':'detect_leaks=1:halt_on_error=1','UBSAN_OPTIONS':'halt_on_error=1'})
            require(not result.stderr.strip(),'Unexpected sanitizer/probe diagnostics')
            rows.append(json.loads(result.stdout));elapsed.append(round(time.monotonic()-start,6))
        validate(rows,cases,shards)
        return {'cases_per_shard':cases,'shards':rows,'elapsed_seconds':elapsed,'sanitizers':['address','undefined'],
                'compiler':subprocess.check_output(['clang','--version'],text=True,timeout=15)}


def compare(base,candidate):
    for result in (base,candidate):
        require(type(result) is dict and set(result)=={'cases_per_shard','shards','elapsed_seconds','sanitizers','compiler'},'Invalid parser evidence')
        require(result['cases_per_shard']==CASES_PER_SHARD and result['sanitizers']==['address','undefined'],'Incomplete sanitizer campaign')
        validate(result['shards'])
        require(type(result['compiler']) is str and bool(result['compiler']),'Missing compiler identity')
        require(type(result['elapsed_seconds']) is list and len(result['elapsed_seconds'])==SHARDS and all(type(x) in (float,int) and 0<x<=900 for x in result['elapsed_seconds']),'Invalid probe duration')
    return base['shards']==candidate['shards'] and base['compiler']==candidate['compiler']


def timing(base,candidate):
    """Observational measurements only; independent runners are not a benchmark lab."""
    compare(base,candidate)  # validate both campaigns before computing summaries
    seconds={role:sum(data['elapsed_seconds']) for role,data in (('baseline',base),('candidate',candidate))}
    cases=CASES_PER_SHARD*SHARDS
    return {'scope':'parser append under ASan/UBSan, independent runners; non-gating',
            'cases_per_role':cases,'seconds':seconds,
            'cases_per_second':{role:round(cases/t,2) for role,t in seconds.items()},
            'candidate_over_baseline_seconds':round(seconds['candidate']/seconds['baseline'],6)}
