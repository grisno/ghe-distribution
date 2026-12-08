# Qualification framework — initial baseline implementation

This is the first increment of the GHE qualification framework. It does not import historical native patches, change release-manifest.json, deploy software, or approve a production release.

## Baseline

`baseline/1.6.1.json` pins the server and client commit/tree pairs verified against both Apache staging/1.6.1 and the corresponding GHE fork branches on 2026-12-07. It establishes reference identity, not a cryptographic signature of the upstream publisher. Builds use the forks, as required by the existing distribution policy.

## Checks

The baseline L1 profile runs source identity, build/stage validation, and native test result validation after the existing Debian 13 build pipeline. Every check must pass; missing evidence fails closed. It records SHA-256 for the evidence and the native test counts. The source identity check requires the pinned manifest and exact checked-out Git commits/trees; tracked source must remain unchanged. The existing CI build steps must succeed before the report can run. Logs and checksums are evidence from the CI run, not independent signatures or proof against a malicious build.

The active workflows now use explicit `workflow_dispatch` with an exact distribution commit SHA. Baseline qualification runs the framework tests and builds the pinned official baseline without packaging or a release tag. The qualification report and evidence are retained separately. The pair comparison is described in [FRAMEWORK-STATUS.md](FRAMEWORK-STATUS.md). Tagged publication is deliberately blocked pending complete L4 qualification; ordinary manual channel builds remain temporary, not production-qualified.

```sh
python3 -m unittest discover -s qualification -p 'test_*.py' -v
python3 qualification/build_report.py --work work --out work/evidence/qualification-l1.json
```

Git identity checks run as the actual checkout owner (including the non-root client checkout); Git ownership protection is not disabled. Regression tests exercise a real ownership change when run as root in the Debian container. Individual failed controls are printed to the CI log as well as recorded in JSON.

The report only declares PASS for baseline L1. Release status is always NOT_QUALIFIED. The other controls remain PENDING until implemented, with no synthetic approval. L1 itself does not qualify a feature candidate or differential comparison; the separate comparison candidate has only the scoped checks described in FRAMEWORK-STATUS.md.

## Subsequent work

- Port and audit the historical GHE 1.0.5 tools (ELF, ABI, differential, memory, integrity and runtime) against pinned Git trees rather than archives.
- Add candidate selection by immutable commit/tree, separate reference and candidate build environments, and feature-specific profiles.
- Add protocol/regression tests, artifact integrity and release gates with independent review. Implement and enforce required checks before allowing production publication.
- Preserve the historical 23-control release checklist: each historical identifier is mapped in policies/controls.json; none is silently marked PASS. The complete historical checklist must be satisfied for a future release.
- Configure direct-commit branch protection and required qualification evidence separately. No pull requests or auto-merge are used.

The L1 report is not evidence that the historical 17 patches are safe, that the two source trees are signed, or that GHE is production-qualified.

The next local corrective increment adds verified Java test identities, browser
counts, native ELF presence checks, nested Java binary API comparison and a
separate signed lab-evidence contract. See [FRAMEWORK-STATUS.md](FRAMEWORK-STATUS.md)
and [LAB-ACCEPTANCE.md](LAB-ACCEPTANCE.md). These additions do not authorize a
production release or alter the upstream repositories.
