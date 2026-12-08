"""Verify independently signed acceptance evidence for a fixed lab scope.

This verifier does not run remote sessions or authorize production publication.
The lab operator must produce the actual observations on disposable systems.
Trust policy (two distinct pinned public keys) is supplied out-of-band.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import re
import stat
import statistics
import subprocess
from pathlib import Path

from ..evidence.integrity import canonical_path, fingerprint, load, require
from .pair import exact, valid_hash, SHA1, SHA256, digest

# Versioned mandatory checks. An implementation's scope and measured workload
# are recorded by a trusted lab. A signed report is not proof of test quality.
CHECKS = {
    'QUAL-001': ('source_provenance',),
    'QUAL-002': ('reference_build', 'candidate_build'),
    'QUAL-003': ('native_suite', 'client_suite'),
    'QUAL-004': ('functional_differential',),
    'QUAL-005': ('native_sanitizers', 'memory_lifecycle'),
    'QUAL-006': ('native_abi_layout',),
    'QUAL-007': ('public_api',),
    'QUAL-008': ('elf_policy',),
    'QUAL-009': ('application_regression', 'performance'),
    'QUAL-010': ('rdp', 'ssh', 'vnc', 'telnet', 'kubernetes', 'tls'),
    'QUAL-011': ('systemd', 'authentication', 'mfa', 'recordings', 'session_isolation', 'concurrency', 'rollback'),
    'QUAL-012': ('artifact_provenance', 'artifact_integrity'),
    'QUAL-013': ('dependency_lock', 'runtime_sbom', 'vulnerability_review'),
    'QUAL-014': ('independent_review',),
}
REQUIRED = tuple(name for group in CHECKS.values() for name in group)
METRICS = {'latency_p95_ms':'upper', 'peak_rss_mib':'upper',
           'cpu_seconds':'upper', 'throughput_per_second':'lower'}
MAX_LOGS = len(REQUIRED) * 2
MAX_LOG_BYTES = 64 * 1024**2
MAX_TOTAL_BYTES = 512 * 1024**2
KEY_BYTES = 16384
SUBJECT_FIELDS = {'repository','distribution_commit','pair_id','pair_report_sha256',
                  'candidate_artifact_sha256','policy_sha256','lab_environment_sha256'}


def parse_date(value):
    require(type(value) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value), 'Invalid UTC timestamp')
    return dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def file_digest(path, cap):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= cap,
            'Invalid or oversized evidence file: '+str(path))
    return fingerprint(path, before)


def safe_log(root, rel):
    canonical_path(rel)
    require(rel.startswith('logs/'), 'Logs must be in logs/')
    path = root
    for part in Path(rel).parts:
        path = path / part
        require(not path.is_symlink(), 'Symlink in evidence path')
    return path


def subject_fields(subject):
    exact(subject, SUBJECT_FIELDS, 'acceptance subject')
    require(subject['repository']=='grisno/ghe-distribution', 'Unexpected repository')
    require(valid_hash(subject['distribution_commit'], SHA1), 'Invalid distribution commit')
    for key in SUBJECT_FIELDS-{'repository','distribution_commit'}:
        require(valid_hash(subject[key], SHA256), 'Invalid subject identity: '+key)


def validate_policy(policy):
    exact(policy, {'schema','keys','max_age_hours','performance'}, 'trust policy')
    require(type(policy['schema']) is int and policy['schema']==1, 'Invalid trust schema')
    require(type(policy['max_age_hours']) is int and 0<policy['max_age_hours']<=168, 'Invalid evidence expiry')
    exact(policy['keys'], {'lab','reviewer'}, 'trust keys')
    keys=policy['keys']
    require(all(valid_hash(v,SHA256) for v in keys.values()) and keys['lab']!=keys['reviewer'], 'Two distinct trusted keys required')
    exact(policy['performance'], set(METRICS), 'performance budgets')
    for n,v in policy['performance'].items():
        require(type(v) in (int,float) and 0 <= v <= 0.25 and math.isfinite(v), 'Invalid relative budget: '+n)


def performance(samples, budgets):
    """Paired, alternating runs on one lab host. All pairs must meet the budget.

    This is a conservative relative comparison, not a significance test. Warmup,
    workload, environment and the metric collection method require lab review.
    """
    require(type(samples) is list and 5 <= len(samples) <= 100, 'At least five paired measurements required')
    ratios={k:[] for k in METRICS}
    for i, sample in enumerate(samples):
        exact(sample, {'order','baseline','candidate'}, 'benchmark sample')
        require(sample['order'] == (['baseline','candidate'] if i%2==0 else ['candidate','baseline']), 'Nonalternating benchmark order')
        for role in ('baseline','candidate'):
            exact(sample[role], set(METRICS), 'metric vector')
            require(all(type(v) in (int,float) and 1e-9<=v<=1e12 and math.isfinite(v) for v in sample[role].values()), 'Invalid benchmark measurement')
        for metric,direction in METRICS.items():
            ratio=sample['candidate'][metric]/sample['baseline'][metric]
            require(math.isfinite(ratio), 'Invalid benchmark ratio')
            ratios[metric].append(ratio)
    out={}
    for name,values in ratios.items():
        direction=METRICS[name]
        worst=max(values) if direction=='upper' else min(values)
        passed=worst<=1+budgets[name] if direction=='upper' else worst>=1-budgets[name]
        out[name]={'median_ratio':statistics.median(values),'worst_ratio':worst,'pass':passed}
    return out


def verify_signature(public_key, pin, payload, signature):
    """Verify Ed25519 detached signature over exact bytes, without executing payload."""
    file_digest(public_key, KEY_BYTES)
    file_digest(signature, 64)
    require(signature.stat().st_size==64, 'Expected 64-byte Ed25519 signature')
    require(payload.stat().st_size<=32*1024**2, 'Oversized signed payload')
    der=subprocess.run(['/usr/bin/openssl','pkey','-pubin','-in',str(public_key),'-outform','DER'],
                       check=True,capture_output=True,timeout=10).stdout
    # RFC 8410 SPKI fixed Ed25519 algorithm identifier and 32-byte key.
    require(len(der)==44 and der[:12]==bytes.fromhex('302a300506032b6570032100'), 'Not an Ed25519 public key')
    require(hashlib.sha256(der).hexdigest()==pin, 'Untrusted public key')
    result=subprocess.run(['/usr/bin/openssl','pkeyutl','-verify','-pubin','-inkey',str(public_key),
                           '-rawin','-in',str(payload),'-sigfile',str(signature)],
                          capture_output=True,timeout=10)
    require(result.returncode==0, 'Signature verification failed')


def assess(root, policy, expected, pair_report, artifact, lab_key, reviewer_key, *, now=None):
    """Quiescent, private directory only. Never accept candidate-supplied trust roots."""
    require(root.is_dir() and not root.is_symlink(), 'Invalid acceptance directory')
    validate_policy(policy)
    subject_fields(expected)
    require(expected['policy_sha256']==digest(policy), 'Trust policy identity mismatch')
    require(file_digest(root/'environment.json',32*1024**2)==expected['lab_environment_sha256'], 'Lab environment digest mismatch')
    environment=load(root/'environment.json')
    exact(environment,{'schema','target','host_id','workload_id'},'lab environment')
    require(type(environment['schema']) is int and environment['schema']==1 and environment['target']=={'os':'debian','os_version':'13','architecture':'amd64'}, 'Unexpected lab target')
    require(all(valid_hash(environment[n], SHA256) for n in ('host_id','workload_id')), 'Invalid lab environment identity')
    require(file_digest(pair_report,32*1024**2)==expected['pair_report_sha256'], 'Pair report digest mismatch')
    require(file_digest(artifact,2*1024**3)==expected['candidate_artifact_sha256'], 'Candidate artifact digest mismatch')
    pair=load(pair_report)
    require(pair.get('status')=='PASS' and pair.get('pair_id')==expected['pair_id'] and pair.get('release_status')=='NOT_QUALIFIED', 'Pair report not successful')
    require(set(pair.get('contexts',{}))=={'baseline','candidate'} and all(c.get('distribution_commit')==expected['distribution_commit'] for c in pair['contexts'].values()), 'Pair commit mismatch')
    now=now or dt.datetime.now(dt.timezone.utc)
    lab=root/'lab.json'; review=root/'review.json'
    lab_sha=file_digest(lab,32*1024**2);review_sha=file_digest(review,32*1024**2)
    verify_signature(lab_key,policy['keys']['lab'],lab,root/'lab.sig')
    verify_signature(reviewer_key,policy['keys']['reviewer'],review,root/'review.sig')
    report=load(lab); approval=load(review)
    require(file_digest(lab,32*1024**2)==lab_sha and file_digest(review,32*1024**2)==review_sha, 'Signed report changed')
    exact(report,{'schema','subject','created_utc','checks','performance'},'lab report')
    exact(approval,{'schema','subject','created_utc','lab_sha256','decision'},'review report')
    require(type(report['schema']) is int and report['schema']==1 and type(approval['schema']) is int and approval['schema']==1, 'Unsupported evidence schema')
    require(report['subject']==expected and approval['subject']==expected, 'Signed subject mismatch')
    require(approval['lab_sha256']==lab_sha, 'Review bound to another lab report')
    created, reviewed = parse_date(report['created_utc']), parse_date(approval['created_utc'])
    require(created<=reviewed<=now and now-created<=dt.timedelta(hours=policy['max_age_hours']), 'Stale or future-dated evidence')
    require(approval['decision']=='APPROVE_EVIDENCE', 'Independent review rejected')
    exact(report['checks'], set(REQUIRED), 'lab check set')
    total=0; paths=set(); log_count=0; outcomes={}
    for name in REQUIRED:
        check=report['checks'][name]
        exact(check,{'status','logs'},'check '+name)
        require(check['status'] in ('PASS','FAIL','NOT_RUN'), 'Invalid lab check status')
        require(type(check['logs']) is list and 1<=len(check['logs'])<=2, 'Missing or excessive log references')
        for item in check['logs']:
            exact(item,{'path','sha256'},'log reference')
            require(item['path'] not in paths, 'Evidence reused across checks')
            paths.add(item['path']);log_count+=1
            path=safe_log(root,item['path']);total+=path.lstat().st_size
            require(log_count<=MAX_LOGS and total<=MAX_TOTAL_BYTES, 'Lab log budget exceeded')
            require(valid_hash(item['sha256'],SHA256) and file_digest(path,MAX_LOG_BYTES)==item['sha256'], 'Log digest mismatch')
        outcomes[name]=check['status']
    metrics=performance(report['performance'],policy['performance'])
    if not all(m['pass'] for m in metrics.values()):outcomes['performance']='FAIL'
    controls={control:'PASS' if all(outcomes[n]=='PASS' for n in checks) else 'BLOCKED' for control,checks in CHECKS.items()}
    return {'schema':1,'subject':expected,'lab_sha256':lab_sha,'review_sha256':review_sha,'controls':controls,
            'performance':metrics,'blocking_controls':[c for c,s in controls.items() if s!='PASS'],
            'status':'EVIDENCE_ACCEPTED' if all(s=='PASS' for s in controls.values()) else 'NOT_QUALIFIED',
            'publication_authorized':False,
            'scope':'Independently signed lab assertions and artifact identity; not an automated proof of the underlying lab tests or publication authorization'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('evidence','policy','subject','pair-report','artifact','lab-key','reviewer-key','out'):
        p.add_argument('--'+arg,type=Path,required=True)
    a=p.parse_args()
    try:
        report=assess(a.evidence,load(a.policy),load(a.subject),a.pair_report,a.artifact,a.lab_key,a.reviewer_key)
        with a.out.open('x') as out:json.dump(report,out,indent=2,sort_keys=True,allow_nan=False);out.write('\n')
        print(report['status'])
        return 0 if report['status']=='EVIDENCE_ACCEPTED' else 1
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError) as exc:
        print('NOT_QUALIFIED: '+str(exc));return 1


if __name__=='__main__':raise SystemExit(main())
