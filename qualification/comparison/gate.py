"""Fail-closed qualification status; scoped evidence cannot authorize production."""
import argparse
import json
from pathlib import Path
from ..evidence.integrity import load, require

ALL=tuple(f'QUAL-{n:03d}' for n in range(1,15))
PROFILES={'baseline_l1':ALL[:3],'feature_l2':ALL[:10],'extended_l3':ALL[:13],'release_l4':ALL}


def assess(policy, report):
    require(type(policy) is dict and policy.get('schema')==1 and tuple(x['id'] for x in policy['controls'])==ALL,'Unexpected control inventory')
    require(set(policy['profiles'])==set(PROFILES) and all(tuple(policy['profiles'][p]['required'])==ids for p,ids in PROFILES.items()),'Unexpected profile policy')
    statuses={c:{'status':'PENDING','scope':'No verified evidence for the complete control'} for c in ALL}
    if report is not None:
        require(report['schema']==1 and report['release_status']=='NOT_QUALIFIED' and report['mode'] in ('self-check','feature','patch') and report['status'] in ('PASS','FAIL'),'Unexpected comparison report')
        if report['status']=='PASS':
            require(set(report['verified_roles'])=={'baseline','candidate'} and all(x['integrity']=='PASS' for x in report['verified_roles'].values()),'Missing independent role verification')
            require(report['parser_equal'] is True and report.get('client_tests_equal') is True and not report['dependency_differences'],'Inconsistent comparison status')
            delta=report['delta']
            require(not any(delta[k] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','header_changes','stage_removed','stage_metadata_changed')),'Inconsistent structural comparison status')
            if report['mode']=='self-check':
                require(not any(delta[k] for k in ('stage_added','elf_added','symbols_added','java_structure_added')),'Inconsistent self-check status')
            scoped={1:'Pinned Git identity and reachability in both isolated builds; not publisher authentication',2:'Both contract builds completed',3:'Native suite outcomes, Java test identities and browser counts for both roles',4:'Parser append differential only',5:'Parser ASan/UBSan only',6:'ELF dynamic symbol/SONAME subset; not complete ABI',7:'Headers, WAR/JAR structure and Java class metadata; not complete public API contract',8:'Static relative ELF hardening checks; no complete release hardening policy',12:'Role-bound artifact inventory and transport; not signed production artifact',13:'OS/Maven dependency equivalence; not vulnerability assessment'}
            for i,scope in scoped.items():statuses[f'QUAL-{i:03d}']={'status':'PARTIAL','scope':scope}
    # No external JSON is allowed to grant release approval. Integration of
    # independent lab checks and authenticated review must precede enabling L4.
    return {'schema':1,'profile':'release_l4','status':'NOT_QUALIFIED','controls':statuses,
            'blocking_controls':[c for c in ALL if statuses[c]['status']!='PASS'],
            'reason':'Full signed release evidence and independent review are not implemented'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--policy',type=Path,required=True);p.add_argument('--report',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    result=assess(load(a.policy),load(a.report) if a.report else None)
    with a.out.open('x') as stream:json.dump(result,stream,indent=2,sort_keys=True);stream.write('\n')
    print(result['status']);return 1

if __name__=='__main__':raise SystemExit(main())
