# GHE qualification framework — comparison candidate

## Purpose and scope

Build and qualify Apache Guacamole from pinned GHE fork revisions for dynamic installations. Keep upstream source, its licenses and notices, and its normal behavior intact. The distribution repository orchestrates builds and tests; it does not apply hardening patches. The qualification framework is not a production deployment tool.

This increment is a **local development candidate**, not a qualified release. The active CI workflows no longer use pull requests. The historical workflow snapshot in `comparison/reference-build.yml.txt` is inert contract input, not a workflow. Original upstream and fork source pins remain unchanged. The distribution release manifest and branch mapping remain unchanged. The comparison defaults to `self-check` (baseline against baseline).

## Explicit no-PR operation

On the qualification feature branch, dispatch `build-release.yml` using the exact current remote SHA. The default-branch version of that workflow already supports manual dispatch; verify the new inputs are available before running it. Do not dispatch using a tag. Do not dispatch a new workflow that is absent from the default branch without confirming GitHub's dispatch requirements.

```sh
repo=grisno/ghe-distribution
ref=ghe/feature/qualification-framework
sha=$(gh api "repos/$repo/git/ref/heads/$ref" --jq .object.sha)
# Run A: L1 baseline and independent verification; no release payload.
gh workflow run build-release.yml --repo "$repo" --ref "$ref" \
  -f channel=official -f qualify_baseline=true -f qualify_pair=false -f expected_sha="$sha"
# Run B: separate baseline/candidate jobs and independent comparison.
gh workflow run build-release.yml --repo "$repo" --ref "$ref" \
  -f channel=official -f qualify_baseline=false -f qualify_pair=true -f expected_sha="$sha"
```

Run A must pass before treating run B as accepted. For retry, repeat all jobs; artifacts from different run attempts are rejected. The ordinary `workflow_dispatch` build channels (both qualification flags false) still create temporary installable artifacts, **not production-qualified releases**. Tagged publication is blocked at both build and publish jobs pending L4. No tags, deployments or remote changes are performed by local tests.

## Implemented increments

- Explicit SHA-bound baseline dispatch, with source identity and independent evidence transport verification.
- Contract-bound pair selection, immutable server/client Git commits and trees, and distinct isolated producer jobs. Modified components must descend from the baseline and use versioned feature refs.
- Comparison of installed package versions, captured Maven dependency file hashes and selected toolchain identities; this is an equivalence check, not a fully locked dependency supply chain or vulnerability assessment.
- Role-bound evidence sealed with inventory, modes, sizes, SHA-256, native stage checksums, symlink topology and native suite results. A separate read-only comparison job verifies role, SHA, run and attempt.
- Static ELF dynamic-symbol/SONAME/NEEDED/RPATH comparison and relative hardening checks; exact header hashes; structural WAR/JAR entry comparison; removed staged paths, altered modes and link targets are rejected. Added structure is rejected in self-check mode. Byte-level stage differences are reported, not assumed to be functional regressions.
- Independent parser append probes using the real selected libguac source under ASan/UBSan, five deterministic shards of ten million cases per role. Hashes/counters are compared. Timing is descriptive only, because independent runners are not a controlled benchmark. The historical boundary exception is narrow in scope but the probe does not cover the full protocol or all parser lifecycle behavior.
- Fail-closed release gate: scoped results may only be PARTIAL; missing evidence never approves a release. The gate is not yet a complete signed release authorization implementation.

## Remaining qualification before production

| Control | Candidate implementation | What remains |
|---|---|---|
| QUAL-001–003 | L1 and pair build/test evidence | Real restored-repository L1 and isolated pair runs; authenticate upstream publisher where required |
| QUAL-004 | Parser append differential | Full parser lifecycle, protocol and application behavior; reviewed expected-delta policy for hardening changes |
| QUAL-005 | Parser ASan/UBSan | Whole native build, leak/credential lifecycle and runtime memory checks |
| QUAL-006–008 | Static ELF, headers, archive structure | Complete ABI layout/API signatures, nested Java artifacts, explicit absolute ELF policy |
| QUAL-009 | Parser timing telemetry | Controlled functional and performance regression suite; numerical budgets |
| QUAL-010 | Native unit suites only | Real isolated RDP/SSH/VNC/Telnet/Kubernetes/TLS lab with end-to-end sessions |
| QUAL-011 | Not implemented | Live systemd, auth/MFA, recordings, concurrency, isolation and rollback |
| QUAL-012 | Role seal and independent verification | Signed production artifact and provenance, trusted signing boundary |
| QUAL-013 | Dependency equality | Reproducible locked inputs, transitive runtime SBOM, current vulnerability policy |
| QUAL-014 | Fail-closed block | Independent authenticated review, complete validated control policy and enforcement |

Do not promote partial controls to PASS based on fixtures, historic test counts, or unverified JSON. The build jobs execute selected code and assume trusted, reviewed source; evidence checks are not a defense against a malicious producer who controls the entire CI job. The container digest is recorded by the contract, but successful pulls and package resolution must be validated in real CI. Do not introduce any hardening patch until the framework has a separately approved qualification scope and acceptance evidence.

## Subsequent local corrective increment

- The pair evidence now carries original Maven Surefire/Failsafe XML files and
  validates executed test identities, counters, failures/skips and browser
  success totals. The independent consumer recomputes them from sealed bytes.
  The browser log pattern and no-skip policy must still be confirmed in a real
  baseline build. Browser identities are not available from the aggregate log.
- Static inspection requires all expected native ELF executables/libraries and
  a nonempty WAR class inventory. The bounded Java metadata parser inspects
  classes inside the outer WAR/JAR and first-level nested JARs, detects changed
  method/field descriptors, visibility, inheritance, generics signatures and
  declared exceptions/constant values. It is conservative; it does not prove
  Java source compatibility, annotations, runtime behavior or complete ABI.
- Added `LAB-ACCEPTANCE.md` and an offline verifier for independently signed lab
  observations, bound to the exact pair, distribution SHA, candidate artifact,
  workload/environment and trusted policy. All 14 control groups have a fixed
  evidence inventory. Paired benchmark ratios are evaluated using explicit
  operator-approved budgets, not independent runner timings. This is a verifier
  of trusted lab assertions, not a laboratory or an automated protocol test.
- Local fixture integration exercises real Git ancestry, ELF inspection,
  compiled Java classes, role archive transport and the complete comparison
  path. The synthetic fixture must never be treated as a Guacamole build.
- Missing actual Guacamole client source/build tools, systemd PID 1 and protocol
  targets prevent local execution of full native/client builds and real lab
  qualification. The build, release and lab trust paths are still NOT_QUALIFIED.
  There are no remote mutations or Pull Requests in this increment.

## R4 — exact Python coverage and hermetic replay

`bash qualification/scripts/check-coverage.sh` executes every `test_*.py` module, measures all production Python statements and branches, exercises the historical CLI rejection paths, and fails closed on missing modules, unexecuted statements/branches or exclusions. Both the explicit L1 build and standalone qualification workflow use this same command. Run only inside a disposable test environment with root, Python, coverage.py, PyYAML, Git, GCC/binutils, OpenSSL and a JDK: the owner-change fixtures deliberately change ownership of private temporary Git checkouts.

100% Python coverage is a source-execution metric. The external process orchestration unit tests use controlled process fixtures, and the static-analysis and evidence tests use synthetic artifacts, real Git, compiled Java/C fixtures and real signatures. Coverage of the Python probe runner does not imply C parser coverage; real native builds, full protocol and runtime verification, release gate qualification and production publication remain outside this result.

R4 also makes the CI-context regression test hermetic: packaged source trees intentionally omit repository metadata, so the test now creates its own disposable Git checkout while still requiring real CI execution to contain a non-symlink `.git` directory and the exact requested HEAD. This allows the exported source package to reproduce the framework tests without inheriting the original checkout metadata.
