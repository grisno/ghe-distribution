# GHE release model

## Source-of-truth repositories

GHE uses two source repositories:

- `grisno/guacamole-server`
- `grisno/guacamole-client`

Each keeps the Apache/fork branch line and a corresponding GHE-derived line:

```text
staging/1.6.1 -> ghe/staging/1.6.1
patch         -> ghe/patch
main          -> ghe/main
next          -> ghe/next
```

The distribution repository never builds directly from `apache/guacamole-server` or `apache/guacamole-client`.

## Release identity

A release is defined by three independent identities:

1. Distribution tag, for example `ghe-1.6.1-r1`.
2. Exact server commit and Git tree.
3. Exact client commit and Git tree.

The human-readable branch is provenance/context. The commit and tree are the immutable source identity.

## Tag policy

A tag matching `ghe-*` triggers the build workflow.

The tag name must exactly match `release-manifest.json:.release`. A mismatched tag fails closed before compilation.

The build verifies that each pinned commit:

- exists in the configured repository;
- is reachable from the configured `ghe/*` branch;
- resolves to the exact Git tree recorded in the manifest;
- passes `git fsck --strict`;
- does not introduce submodules.

## Build boundary

Compilation and qualification occur in an ephemeral Debian 13 GitHub Actions container.

The runtime Guacamole server does not need Maven, JDK, npm, Firefox, GCC, Autotools or other build/test tooling.

The CI build performs:

- full Maven package/tests for guacamole-client;
- JavaScript Karma tests through Firefox ESR as required by the upstream client test configuration;
- Autotools configure/build for guacamole-server;
- serial native `make check` with core dumps disabled and a hard timeout;
- staged native installation through `DESTDIR`;
- native path allowlist validation;
- deterministic archive ordering/timestamps;
- SHA-256 manifests and build-environment evidence.

## Publication boundary

Build and publication are separate jobs.

The build job has `contents: read` only. The publication job runs only after a successful tagged build and receives the permissions required to:

- publish the GitHub Release;
- request an OIDC token;
- generate a GitHub build-provenance attestation.

The release contains the qualified `.tar.zst` payload and its SHA-256 checksum.

## Production deployment

Production must consume a published GHE release artifact. It must not compile source code.

The production updater is expected to verify, at minimum:

1. release/artifact identity;
2. GitHub attestation;
3. outer SHA-256;
4. internal `SHA256SUMS`;
5. release manifest;
6. target OS/architecture;
7. expected server/client commit and tree;
8. staged native path policy;

before any service is stopped or production file is replaced.

## Upstream synchronization

Synchronization from Apache into the fork branches and propagation into the corresponding `ghe/*` branches is a separate, controlled operation. Creating a GHE release does not implicitly synchronize any source branch.
