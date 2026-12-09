# GHE qualification framework — comparison candidate

## Purpose and scope

Build and qualify Apache Guacamole from pinned GHE fork revisions for dynamic installations. Keep upstream source, its licenses and notices, and its normal behavior intact. The distribution repository orchestrates builds and tests; it does not apply hardening patches. The qualification framework is not a production deployment tool.

This increment is a **local development candidate**, not a qualified release. The active CI workflows no longer use pull requests. The historical workflow snapshot in `comparison/reference-build.yml.txt` is inert contract input, not a workflow. Original upstream and fork source pins remain unchanged. The distribution release manifest and branch mapping remain unchanged. The active comparison uses `patch`; the original `self-check` (baseline against baseline) is preserved as a test fixture.

## Explicit no-PR operation

The qualification feature branch bootstraps its own CI on an exact branch `push`; no Pull Request is required. GitHub only accepts `workflow_dispatch` for a workflow that exists on the default branch, so feature-branch validation must not depend on new manual-dispatch inputs that are absent from `main`. The automatic path is restricted to `refs/heads/ghe/feature/qualification-framework` and binds `GHE_EXPECTED_SHA` to `github.sha`.

A push to that branch runs both active workflows. `qualification.yml` executes exact full Python coverage. `build-release.yml` executes the pinned baseline L1 build and independent evidence verification plus isolated baseline/candidate producers and the independent pair comparison. The push path forces the official source channel, creates no release payload, publishes no tag and leaves the production publish job disabled. Manual dispatch remains available once the corresponding workflow definition/inputs exist on the default branch.

For retries, repeat all jobs from the same commit; artifacts from different run attempts are rejected. Tagged publication remains blocked at both build and publish jobs pending L4. Local tests create no tags or deployments.

## Implemented increments

- Explicit SHA-bound baseline dispatch, with source identity and independent evidence transport verification.
- Contract-bound pair selection, immutable server/client Git commits and trees, and distinct isolated producer jobs. Modified components must descend from the baseline and use versioned feature refs or the explicit `ghe/patch` channel in patch mode.
- Comparison of installed package versions, captured Maven dependency file hashes and selected toolchain identities; this is an equivalence check, not a fully locked dependency supply chain or vulnerability assessment.
- Role-bound evidence sealed with inventory, modes, sizes, SHA-256, native stage checksums, symlink topology and native suite results. A separate read-only comparison job verifies role, SHA, run and attempt.
- Static ELF dynamic-symbol/SONAME/NEEDED/RPATH comparison and relative hardening checks; exact header hashes with a byte- and source-bound review of the eight known patch deltas; structural WAR/JAR entry comparison; removed staged paths, altered modes and link targets are rejected. Added structure is rejected in self-check mode. Byte-level stage differences are reported, not assumed to be functional regressions.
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
  the deployable Guacamole WAR and `guacamole-*` extension artifacts, including
  nested Guacamole JARs under an explicit depth/entry/byte budget. Third-party
  archives remain structurally inventoried and are covered by dependency/hash
  equality instead of being promoted into GHE's public Java API surface. The
  parser detects changed method/field descriptors, visibility, inheritance,
  generics signatures and declared exceptions/constant values. It is
  conservative; it does not prove Java source compatibility, annotations,
  runtime behavior or complete ABI.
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
  Framework integration is direct to the dedicated feature branch; no Pull Request is created and client/server repositories are not modified.

## R4 — exact Python coverage and hermetic replay

`bash qualification/scripts/check-coverage.sh` executes every `test_*.py` module, measures all production Python statements and branches, exercises the historical CLI rejection paths, and fails closed on missing modules, unexecuted statements/branches or exclusions. Both the explicit L1 build and standalone qualification workflow use this same command. Run only inside a disposable test environment with root, Python, coverage.py, PyYAML, Git, GCC/binutils, OpenSSL and a JDK: the owner-change fixtures deliberately change ownership of private temporary Git checkouts.

100% Python coverage is a source-execution metric. The external process orchestration unit tests use controlled process fixtures, and the static-analysis and evidence tests use synthetic artifacts, real Git, compiled Java/C fixtures and real signatures. Coverage of the Python probe runner does not imply C parser coverage; real native builds, full protocol and runtime verification, release gate qualification and production publication remain outside this result.

R4 also makes the CI-context regression test hermetic: packaged source trees intentionally omit repository metadata, so the test now creates its own disposable Git checkout while still requiring real CI execution to contain a non-symlink `.git` directory and the exact requested HEAD. This allows the exported source package to reproduce the framework tests without inheriting the original checkout metadata.

## R5 — feature-branch CI bootstrap and immutable action refs

R5 removes the default-branch dispatch bootstrap dependency. The two active workflows accept automatic `push` only for `ghe/feature/qualification-framework`; the qualification context rejects `push` on `main` or any other ref. Baseline and pair evidence remain bound to the exact `GITHUB_SHA`, repository, run and attempt. This permits real CI qualification of the framework branch before any direct integration into `main`.

R5 also corrects truncated `actions/checkout` object IDs in the active qualification paths. Regression tests now require every hexadecimal GitHub Action `uses:` reference in active workflows to be a complete 40-character commit ID. The corrected checkout object is `3d3c42e5aac5ba805825da76410c181273ba90b1`.

The local R5 audit executes 183 tests with 1,592/1,592 production Python statements and 366/366 branches covered, with no exclusions. This remains a framework/source validation result until the feature-branch GitHub Actions runs complete successfully and their generated evidence is independently verified.

### R5 CI portability corrections from the first real feature-branch run

The first real Debian 13 feature-branch run exposed three environment-sensitive defects which local fixtures could not prove: Git ownership protection in the standalone workflow, a coverage.py 7.6 branch arc in the feature-mode client-test comparator, and missing Debian runtime/build utilities. The standalone checkout validation now uses only a command-scoped `safe.directory` exception; no persistent/global Git safety setting is changed. The feature-mode regression suite exercises both the browser-count short-circuit and suite-subset rejection paths so the Debian 13 coverage gate remains exact rather than lowering the threshold.

The reviewed build contract now installs `gettext-base`, because upstream Guacamole's license-generation phase invokes `envsubst`. The isolated pair bootstrap additionally installs `libclang-rt-dev`, providing the compiler-rt sanitizer runtimes required by the ASan/UBSan parser probe on Debian 13. The standalone framework job installs `build-essential` rather than a bare compiler because its ELF integration fixtures require the glibc development startup objects as well as GCC/binutils. The Debian 13 coverage regression also exercises the successful feature-equivalence path so the generator is exhausted and the coverage.py 7.6 exit arc is measured. The contract, workflow digest, step digest and pair binding were regenerated together and validated by the contract tests. These are build/qualification environment corrections only; no Guacamole client/server source or hardening patch is introduced.

Local transient Python bytecode, coverage databases and qualification work/output directories are ignored by Git so repeated audits cannot accidentally enter a source tree or evidence package.

The second real feature-branch run confirmed both isolated pair producers PASS, including complete client/server builds, native suites, sanitizer probe execution and sealed artifact upload. The independent consumer then exposed a real packaging topology absent from the synthetic fixtures: several Guacamole extension JARs embed another Guacamole JAR which itself carries dependency JARs. The Java scanner now treats only deployable Guacamole artifacts as the GHE API surface, follows nested `guacamole-*` JARs with an explicit maximum depth of two, and continues to inventory all third-party archives structurally. A third nested level is rejected. Replaying the two real run artifacts locally yields identical static/ABI structure with no structural regressions; nondeterministic build bytes remain reported separately as `stage_changed` rather than being misrepresented as API equivalence.

## Patch-channel differential review

The active pair is the immutable staging/1.6.1 reference versus the exact patch commits deployed in AGR on 2026-12-09. The original self-check descriptor remains a separate test fixture. Run 48293457066 detected eight changed C headers and the Maven Linux host kernel build/flavor difference. All raw header changes and before/after SHA-256 values remain in the report. Only the eight reviewed byte pairs for the exact baseline and candidate server identities are accepted as expected differences in patch mode; missing, additional or altered hashes and other source identities remain blocking. The changes comprise nine explicit no-argument prototypes, a final newline and a handshake-disconnect documentation clarification. This limited review is not a proof of complete C source/API compatibility. The Maven OS line normalization preserves kernel release base, architecture, family, tool versions and diagnostics; only the observed AWS/Azure host build/flavor is separated and its raw value recorded. Runtime equivalence, kernel security equivalence and performance remain unqualified. The release gate stays NOT_QUALIFIED.
