# GHE release and build model

## Source-of-truth repositories

GHE uses two source repositories:

- `grisno/guacamole-server`
- `grisno/guacamole-client`

The distribution repository never builds directly from `apache/guacamole-server` or `apache/guacamole-client`.

The GHE source lines are:

```text
staging/1.6.1 -> ghe/staging/1.6.1
patch         -> ghe/patch
main          -> ghe/main
next          -> ghe/next
```

## Distribution repository model

`grisno/ghe-distribution` uses `main` as the orchestration branch. It does not need one distribution branch per Guacamole source line.

Manual builds select a channel, and `branch-map.json` resolves that channel to the corresponding server/client source branches:

```text
official -> release-manifest.json (pinned commit/tree)
staging  -> ghe/staging/1.6.1
patch    -> ghe/patch
develop  -> ghe/main
next     -> ghe/next
```

## Manual branch builds

`workflow_dispatch` accepts the channels `official`, `staging`, `patch`, `develop`, and `next`.

For `staging`, `patch`, `develop`, and `next`, the workflow:

1. resolves the selected server and client branch HEADs;
2. converts each HEAD into an exact commit SHA and Git tree;
3. checks out those commits detached;
4. validates the repositories with `git fsck --strict`;
5. rejects submodules;
6. compiles and qualifies client and server;
7. records the exact branch, commit and tree in the effective provenance manifest;
8. uploads a temporary artifact.

The source branch may continue moving after the workflow starts; the build remains bound to the exact commit/tree captured by that run.

Manual artifacts have a one-day retention window. A consuming client may delete the artifact immediately after it has downloaded and verified it.

## Official identity

An official release is defined by three independent identities:

1. Distribution tag, for example `ghe-1.6.1-r1`.
2. Exact server commit and Git tree.
3. Exact client commit and Git tree.

The human-readable branch is provenance/context. The commit and tree are the immutable source identity.

`release-manifest.json` is the authoritative source selector for official builds.

## Tag policy

A tag matching `ghe-*` triggers the official build and publication workflow.

The tag name must exactly match `release-manifest.json:.release`. A mismatched tag fails closed before compilation.

The build verifies that each pinned commit:

- exists in the configured repository;
- is reachable from the configured `ghe/*` branch;
- resolves to the exact Git tree recorded in the manifest;
- passes `git fsck --strict`;
- does not introduce submodules.

A manually triggered `official` build uses the same pinned commits and trees but produces only a temporary artifact. It does not publish a GitHub Release.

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

The client WAR is detected from the build output instead of assuming a fixed Guacamole version in its filename. This allows branch-head builds from `patch`, `main`, and `next` without binding the build logic to `1.6.1`.

## Publication boundary

Build and publication are separate jobs.

The build job has `contents: read` only. The publication job runs only after a successful tagged build and receives the permissions required to:

- publish the GitHub Release;
- request an OIDC token;
- generate a GitHub build-provenance attestation.

Manual builds never execute the publication job.

## Production deployment

Production must consume a published GHE release artifact. It must not compile source code or deploy a manual branch artifact as an official release.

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
