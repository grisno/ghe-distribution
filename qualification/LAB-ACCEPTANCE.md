# Independent lab acceptance contract — development candidate

The distribution orchestrator builds Apache Guacamole from pinned fork commits;
this module checks independent evidence from a disposable, authorized lab. It
never connects to external systems, creates releases, or approves publication.
It does not replace execution of the lab tests. Do not deploy a test artifact on
production infrastructure to collect qualification evidence.

## Trust and inputs

The lab and reviewer keys must be distinct Ed25519 public keys. The administrator
supplies the trust policy and public keys outside the candidate repository. No
keys, signing secrets or default trust roots are shipped. Do not use the test
fixture keys or accept keys/policies from the build artifact. The policy contains
`schema: 1`, `keys: {lab: <SHA256 of DER SPKI>, reviewer: <SHA256 of DER SPKI>}`,
`max_age_hours` (1–168), and `performance` with four explicit relative budgets
(0–0.25). The administrator must choose these budgets against an approved
workload; there is no implicit 10% or other default.

`subject.json` is provided from the independently approved run context. It has
exactly these fields:

- `repository`: `grisno/ghe-distribution`;
- `distribution_commit`: the immutable distribution Git commit (40 hex chars);
- `pair_id`: the comparison contract's 64-char SHA256;
- `pair_report_sha256`: digest of the independently obtained pair report;
- `candidate_artifact_sha256`: digest of the candidate artifact under review;
- `policy_sha256`: SHA256 of canonical JSON policy bytes (sorted keys, compact
  separators, ASCII escapes, no NaN);
- `lab_environment_sha256`: SHA256 of the lab's `environment.json` bytes.

`environment.json` has schema 1, target `{os: debian, os_version: '13',
architecture: amd64}`, and two 64-char digests: `host_id` (documented lab hardware,
software and resource configuration) and `workload_id` (versioned workload).
The signed evidence binds these identities; the verifier cannot independently
prove that the lab ran on the described hardware or ran every claimed test.

## Evidence directory

The laboratory independently creates `lab.json` with `schema: 1`, `subject`
(exactly the approved subject), `created_utc` (`YYYY-MM-DDTHH:MM:SSZ`), `checks`,
and `performance`. The keys in `checks` must be exactly the names in
`qualification.comparison.lab_evidence.REQUIRED`. Each entry has `status`
(`PASS`, `FAIL`, or `NOT_RUN`) and `logs` containing one or two distinct
`{path, sha256}` objects relative to the evidence directory under `logs/`.
Every referenced file is checked by SHA256. A failure or NOT_RUN blocks its
control. Logs must not contain credentials or personal data.

`performance` consists of at least five and at most 100 paired runs on the same
isolated host. Each entry has `order` alternating baseline/candidate then
candidate/baseline, and `baseline` and `candidate` metric vectors. Each vector
has `latency_p95_ms`, `peak_rss_mib`, `cpu_seconds`, `throughput_per_second`.
Every paired ratio must satisfy its policy budget; medians are descriptive.
Use a documented warmup, repeatable workload and stable environment. This is
not a statistical equivalence test and independent-runner times are not used.

The reviewer examines the actual test definitions, logs, build provenance and
workload independently. The reviewer creates `review.json` with `schema: 1`,
`subject`, `created_utc`, `lab_sha256` (hash of the exact `lab.json` bytes), and
`decision` (`APPROVE_EVIDENCE` or a rejection). `lab.sig` and `review.sig` are
64-byte detached Ed25519 signatures of the respective exact JSON bytes. Signing
is performed outside the candidate CI job. The verifier checks the approved
key fingerprints, both signatures, subject, freshness, artifact digest and log
digests. Operate on a quiescent private evidence directory.

## Required real tests (not supplied by this verifier)

| Control | Acceptance scope to be performed in lab |
|---|---|
| QUAL-001 | Establish upstream source provenance and pin commits/trees; verify both sources. |
| QUAL-002 | Build baseline and candidate independently using the reviewed contract. |
| QUAL-003 | Complete native, Java and browser tests with original identities retained. |
| QUAL-004 | Compare documented application and protocol behavior on equivalent workloads. |
| QUAL-005 | Run full native sanitizer and lifecycle checks; inspect leaks and cleanup. |
| QUAL-006 | Compare ABI layout, public types and symbols with actual debug build metadata. |
| QUAL-007 | Compare actual public APIs, including Java and native contracts. |
| QUAL-008 | Audit absolute ELF hardening policy and explain any approved baseline constraints. |
| QUAL-009 | Application regression and paired performance on a controlled host. |
| QUAL-010 | Actual authorized RDP, SSH, VNC, Telnet and Kubernetes sessions and TLS checks. |
| QUAL-011 | Disposable Debian 13 service validation, auth/MFA, recordings, concurrency, session isolation and rollback. |
| QUAL-012 | Verify signed build provenance, exact staged payload and installation artifact integrity. |
| QUAL-013 | Reproduce dependency pins; generate actual runtime SBOM and review current advisories. |
| QUAL-014 | Independent review of the complete evidence and acceptance scope. |

## Verification

```sh
python3 -m qualification.comparison.lab_evidence \
  --evidence /path/to/approved-evidence \
  --policy /path/to/trusted-policy.json \
  --subject /path/to/approved-subject.json \
  --pair-report /path/to/pair-report.json \
  --artifact /path/to/candidate.tar.zst \
  --lab-key /path/to/trusted-lab.pem \
  --reviewer-key /path/to/trusted-reviewer.pem \
  --out /path/to/decision.json
```

Exit zero with `EVIDENCE_ACCEPTED` means the independently signed assertions
meet this contract. It does not mean the underlying lab tests have been
independently reproduced by the verifier. Exit nonzero, missing evidence,
unsigned/expired evidence or any blocked control means NOT_QUALIFIED. The
output always has `publication_authorized: false`. No publication trust path
has been configured in CI; the release workflow remains explicitly disabled.
The unit tests create temporary Ed25519 keys and synthetic observations only;
never treat those results as production approval.
