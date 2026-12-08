# Guacamole Hardening Edition — Distribution

Build, qualification and release orchestration for **Guacamole Hardening Edition (GHE)**.

This repository does not contain a third copy of Apache Guacamole source code. It consumes exact, pinned commits from the GHE-derived branches of:

- `grisno/guacamole-server`
- `grisno/guacamole-client`

## Branch model

Both source forks maintain the same GHE branch family:

| Upstream/fork line | GHE-derived line |
|---|---|
| `staging/1.6.1` | `ghe/staging/1.6.1` |
| `patch` | `ghe/patch` |
| `main` | `ghe/main` |
| `next` | `ghe/next` |

A distribution release never builds "whatever is latest". `release-manifest.json` pins the exact repository, branch, commit and tree for both server and client.

## Release flow

```text
guacamole-server:ghe/* ----\
                           +--> ghe-distribution tag
guacamole-client:ghe/* ----/          |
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
                           production updater
                         verify -> deploy -> health
```

A tag matching `ghe-*` triggers the release workflow. The tag must match the `release` value in `release-manifest.json`.

## Security model

- Build/test dependencies exist only in the ephemeral GitHub runner.
- Build and tests run only inside an ephemeral Debian 13 CI container. Build-time root privileges are confined to that disposable container and never exist on the production Guacamole host.
- JavaScript tests use Firefox ESR headless only in CI.
- Native `make check` is serial, has core dumps disabled, and is time-bounded.
- FreeRDP 3 keeps Guacamole's global `-Werror`; only `deprecated-declarations` is demoted from error to warning, matching the previously-qualified GHE build path.
- Native installation is staged through `DESTDIR` and checked against a path allowlist.
- The production `guacd.service` is not shipped for automatic replacement; any generated upstream unit is retained only as build evidence.
- Build and release are separate jobs. The build job has read-only repository permissions; write/attestation permissions exist only in the publication job.
- Official GitHub Actions used by the workflow are pinned to immutable commit SHAs.

## Current release manifest

The initial manifest targets GHE 1.6.1 from `ghe/staging/1.6.1`. Update the pinned commits/trees deliberately before creating a release tag.

## Independence

Guacamole Hardening Edition is an independent derivative project. Apache Guacamole and Apache are trademarks of the Apache Software Foundation. This project does not imply endorsement by the Apache Software Foundation.
