"""Fail-closed qualification status; scoped evidence cannot authorize production."""
import argparse
import json
from pathlib import Path
from ..evidence.integrity import load, require

ALL=tuple(f'QUAL-{n:03d}' for n in range(1,15))
PROFILES={'baseline_l1':ALL[:3],'feature_l2':ALL[:10],'extended_l3':ALL[:13],'release_l4':ALL}


# Byte-bound review of the upstream patch pair in run 48293457066.
# Nine empty-parameter declarations become explicit (void); fips.h gains a
# terminal newline and user.h clarifies handshake disconnect behavior.
# Not a general C API equivalence proof; no other header delta is approved.
REVIEWED_PATCH_SOURCES={
    "baseline": {
        "repository": "grisno/guacamole-server",
        "branch": "ghe/staging/1.6.1",
        "commit": "59fa92bfc8bd6df4f0392fe99dfc78b0a0457cc7",
        "tree": "d2d9ae6db2e56f927614d3f6b5a3c158d354cb1b"
    },
    "candidate": {
        "repository": "grisno/guacamole-server",
        "branch": "ghe/patch",
        "commit": "d1aa494679c01cb34ed9bcb7e14c449c83447624",
        "tree": "15742235e36eb1fbf09fd86e5638bfbde46543ab"
    }
}
REVIEWED_PATCH_HEADERS={
    "stage-native/usr/local/include/guacamole/argv.h": [
        "b3d06a1d6bf27471d03102bbc6ec72078bd1fe69766925a362e6165a7aeb8065",
        "031ffc8a490a9d6cab505923db9509ecf49adaec11c2052ce7c619f16286174c"
    ],
    "stage-native/usr/local/include/guacamole/client.h": [
        "2f738cc7c655cee929e3bd4c491a5028d9ca1abf2d1f26b36bc9c481ffcaa050",
        "5d4072e8e44e8f58357a27a27dfba0dff5033b3fdc8b43c9d882260614feaa8e"
    ],
    "stage-native/usr/local/include/guacamole/error.h": [
        "4016563ff79cf35d26d1abd050e364ceadcfee0c1b588de2589d9fc9f460c3ac",
        "65d9a5eaa7227c71a79ba5e8fddca6f1394bc9e93500244ef390feae10485261"
    ],
    "stage-native/usr/local/include/guacamole/fips.h": [
        "28148d63a1dc539e833fa216142e3426b7e1197efa582e16bdf26025d0fbc4ae",
        "b38518becffa8dbb094f7163ea0680ea217b46aed5c952e77dbd3ddff73c1de1"
    ],
    "stage-native/usr/local/include/guacamole/parser.h": [
        "e5e7caa05f05f7a14e506ac07c9ccdc06bc84c90badb980362eb0ae1d608e67a",
        "5fe4982cb50f6e1e7d3f3de2ee89d2bc7e54be816a451025abbeb103243f1200"
    ],
    "stage-native/usr/local/include/guacamole/socket.h": [
        "90ad289e13eaef51eced4e65fdb5549422cf24be2b43aa2d0dd2582e49231da2",
        "2867fb72628e2055413ca62a10d04a1902ff494cb786f8e913bedf7fa6bb95aa"
    ],
    "stage-native/usr/local/include/guacamole/timestamp.h": [
        "fbc51be872a45115baea7e7eddb6dd8c79d754dd0543ebfd994003087406e72b",
        "0519885f435e57d603b4926b99f1dfc6bb1747cc607a8756465d50ef6ba6a1e4"
    ],
    "stage-native/usr/local/include/guacamole/user.h": [
        "0c307f57ccd3ae612bf47cfd6d079e9836c613713fcba977889aacb4c6b9828e",
        "dff9f15408bb025318b82afb55deee36d6e940c6c93e01f8b39fcf8b8a9c8631"
    ]
}


def unreviewed_headers(mode, contexts, delta):
    allowed=mode=='patch' and all(contexts.get(role,{}).get('server')==source
                                 for role,source in REVIEWED_PATCH_SOURCES.items())
    digests=delta.get('header_digests',{})
    return [name for name in delta['header_changes']
            if not allowed or name not in REVIEWED_PATCH_HEADERS
            or digests.get(name)!=REVIEWED_PATCH_HEADERS[name]]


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
            require(not any(delta[k] for k in ('elf_removed','abi_changes','elf_hardening_regressions','java_structure_changes','stage_removed','stage_metadata_changed')),'Inconsistent structural comparison status')
            require(not unreviewed_headers(report['mode'],report.get('contexts',{}),delta),'Unreviewed header changes')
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
