# GHE baseline evidence integrity — phase 1.2

This increment is limited to the pinned Debian 13 / amd64 Guacamole 1.6.1 baseline on explicit SHA-bound manual qualification runs (historically pull requests). It does not import historical patches or approve a release. The existing L1 report remains unchanged: three implemented controls; release NOT_QUALIFIED. Ordinary manual builds remain unchanged by the evidence collector; the comparison candidate blocks tagged publication pending L4. QUAL-012 is not promoted in the release policy by this increment.

## Collection and separate verification

After successful L1 qualification, `python3 -m qualification.evidence.collector` copies both complete stage trees, existing build evidence, the source manifest, the native test reports and suite/configuration diagnostics into a private, quiescent evidence directory. It captures installed Debian packages, OS release, kernel, architecture and run context. The expected distribution checkout is checked against `GITHUB_SHA` and the known `GITHUB_WORKSPACE`; the pinned components are read from the versioned baseline. The scoped Git safe-directory exception applies only to that checkout and is not persisted.

The manifest is external to the evidence tree and contains SHA-256, type, size and mode, plus symlink destinations. It rejects missing evidence, mismatched source/run identity, incorrect toolchain metadata, incomplete stage checksum inventories, missing minimum runtime files, unexpected links and unsafe filesystem entries. The baseline-specific policy expects the 14 native library links observed in run 47717631011 and all six native suites / 131 tests. Package inventory validates the required build package names and version syntax, not vulnerability status or reproducible dependency pins.

The producer makes a TAR.GZ containing the entire sealed inventory and verifies a fresh extraction. TAR preserves the directory structure, permission modes and symlinks. UID/GID and timestamps are normalized; ownership, ACLs and extended attributes are outside this contract. The file-count limit is 50,000 entries and uncompressed regular-file data is limited to 2 GiB.

A separate read-only CI job downloads the archive, reconstructs the expected context from its own checkout and GitHub run metadata, and verifies the archive, inventory and producer report. It rejects missing/extra archive entries and discrepancies. Artifacts include the run attempt in their names; rerun all jobs together if retrying a failed qualification. The original L1 diagnostic artifact remains available with a run-attempt suffix.

This provides integrity and run-context consistency in a trusted, isolated CI environment, not independent cryptographic publisher authentication. It is not designed to resist a malicious producer who can replace all evidence and its manifest, or concurrent hostile modifications to the source directory. Signed provenance and enforcement of release policy are later work. No build or test output may be treated as production-qualified simply because these checks pass.

## Run locally

```sh
python3 -m unittest discover -s qualification -p 'test_*.py' -v
```

The CI commands (when running within an actual SHA-bound baseline qualification job) are:

```sh
python3 -m qualification.evidence.collector --repo "$GITHUB_WORKSPACE" --work work --out qualification-output
python3 -m qualification.evidence.verify_ci --repo "$GITHUB_WORKSPACE" --source qualification-download
```

The second command is intended for the separate verification job, using the downloaded artifact. Neither command needs production access. Fixture tests use synthetic files and package metadata where the original CI archive is incomplete. They are not a replacement for a real baseline rebuild.

## Corrective audit increment

The collection preflight accounts for the complete selected input before copying it. Inventory validates the aggregate entry and byte budget before hashing any regular file. Text and JSON metadata reads are bounded at 32 MiB; L1 hashes files in streaming mode. The 2 GiB and 50,000-entry budgets refer to regular payload bytes and inventory entries, not a proof of a global memory/disk cap or resistance to a hostile concurrent writer. The selected tree must be quiescent. L1 individual evidence file size is bounded; aggregate collection preflight occurs after L1, before the copy. The producer step has a 15 minute timeout and verifier job has a 20 minute timeout.

The explicit baseline qualification build requires `python3-coverage` from Debian and checks exact statement/branch coverage of all production Python modules in the framework, including `comparison/`, with no exclusions. This check is not a branch protection rule and is not a production release gate. The coverage report is uploaded separately. On partial retries, an artifact from a different run attempt is not reused; rerun all jobs. The workflow diagnoses a failed evidence download explicitly.

Local performance measurements use synthetic stage trees; they are not hard CI latency limits. Mutation testing is limited to the reported sample of output changes; it is not an exhaustive mutation score or MC/DC certification. The independent job and full real build must be validated in GitHub Actions before any promotion to main.
