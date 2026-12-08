# Guacamole Hardening Edition — Distribution

Build, qualification and release orchestration for **Guacamole Hardening Edition (GHE)**.

This repository does not contain a third copy of Apache Guacamole source code. It builds from the GHE-derived branches of:

- `grisno/guacamole-server`
- `grisno/guacamole-client`

## Build channels

`ghe-distribution` uses a single orchestration branch (`main`). Manual builds select one of these source channels:

| Channel | Server source | Client source | Persistence |
|---|---|---|---|
| `official` | pinned commit/tree from `release-manifest.json` | pinned commit/tree from `release-manifest.json` | temporary when run manually; permanent only when published by tag |
| `staging` | `ghe/staging/1.6.1` HEAD | `ghe/staging/1.6.1` HEAD | temporary |
| `patch` | `ghe/patch` HEAD | `ghe/patch` HEAD | temporary |
| `develop` | `ghe/main` HEAD | `ghe/main` HEAD | temporary |
| `next` | `ghe/next` HEAD | `ghe/next` HEAD | temporary |

The channel-to-branch mapping is defined in `branch-map.json`.

Manual branch builds resolve each selected branch to an exact commit and Git tree at the start of the run. Those immutable identities are written into the generated provenance manifest included in the artifact.

## Manual build flow

The workflow can be started with `workflow_dispatch` and a `channel` input:

```text
client / GitHub UI / API
        |
        +--> official
        +--> staging
        +--> patch
        +--> develop
        +--> next
                |
                v
        GitHub Actions runner
                |
        build + tests + qualification
                |
                v
        temporary GitHub artifact
                |
                v
        download by run/artifact ID
```

Manual artifacts are retained for **1 day** as a safety window. A client using the GitHub API may delete the artifact immediately after a successful download.

No tag is required for `staging`, `patch`, `develop` or `next`.

## Official release flow

A production release remains immutable and tag-driven:

```text
release-manifest.json
  exact server commit + tree
  exact client commit + tree
            |
            v
     tag ghe-X.Y.Z
            |
            v
      GitHub Actions
      Debian 13 / amd64
            |
    build + tests + qualification
            |
            v
   immutable runtime payload
   SHA256 + provenance
   GitHub artifact attestation
            |
            v
      GitHub Release
```

A tag matching `ghe-*` triggers the release workflow. The tag must match the `release` value in `release-manifest.json`.

## Security model

- Builds never use Apache repositories directly; only `grisno/guacamole-server` and `grisno/guacamole-client` are accepted.
- Source branches must be under `ghe/*`.
- Tagged releases require pinned commits and pinned Git trees.
- Manual branch builds snapshot the selected branch HEAD to an exact commit/tree before compilation.
- Build/test dependencies exist only in the ephemeral GitHub runner.
- Build and tests run only inside an ephemeral Debian 13 CI container.
- JavaScript tests use Firefox ESR headless only in CI.
- Native `make check` is serial, has core dumps disabled, and is time-bounded.
- FreeRDP 3 keeps Guacamole's global `-Werror`; only `deprecated-declarations` is demoted from error to warning, matching the qualified GHE build path.
- Native installation is staged through `DESTDIR` and checked against a path allowlist.
- The production `guacd.service` is not shipped for automatic replacement; any generated upstream unit is retained only as build evidence.
- Build and release are separate jobs. The build job has read-only repository permissions; write/attestation permissions exist only in the tagged publication job.
- Official GitHub Actions used by the workflow are pinned to immutable commit SHAs.

## Current official manifest

`release-manifest.json` currently defines the pinned source identity for the next official GHE release candidate. It is not used as the source selector for manual `staging`, `patch`, `develop` or `next` builds.

## Independence

Guacamole Hardening Edition is an independent derivative project. Apache Guacamole and Apache are trademarks of the Apache Software Foundation. This project does not imply endorsement by the Apache Software Foundation.
