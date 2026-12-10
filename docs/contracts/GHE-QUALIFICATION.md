# GHE Qualification

GHE Security Architecture v1.0 | 2026-12-10  
Status: architecture baseline; implementation and qualification tracked separately.

MUST denotes a mandatory contract requirement. Pending implementation choices do not weaken these requirements. See [release model](../RELEASE-MODEL.md).

## Acceptance gate

Use the existing distribution qualification framework; do not build a parallel framework. A passing build is not qualification. Every candidate has a frozen baseline and candidate commit/tree for both source repositories, distribution commit, dependency/toolchain identity, configuration, target and evidence hashes. Record intended source changes and reasons. Compare each incremental patch and cumulative candidate against the relevant unmodified GHE/Apache baseline. Preserve existing framework gates; add control-specific checks without weakening them.

## Minimum evidence by increment

| Scope | Required evidence |
|---|---|
| Configuration | Defaults preserve upstream; valid values; invalid/contradictory inputs rejected; restart and rollback |
| CSP | Effective headers; report-only vs enforced behavior; normal page loading; no unexpected CSP violations; AngularJS/MessageFormat equivalence; extensions and locale fallback |
| HTTP headers | Endpoint-specific response checks; redirects, errors, cache, CORS, cookies, SSO and embedding as applicable |
| Access policy | Deterministic CIDR and precedence tests, proxy trust, IPv4/IPv6, group inheritance, provider identity, denied access without granting new rights |
| Integration | Login/logout, configured JDBC/LDAP/TOTP and branding, REST, HTTP tunnel, WebSocket, reconnect, sharing, permissions and remote session features affected by change |
| Native | Existing native suites, sanitizers and ABI checks as applicable to changed code; no claim of whole-system coverage from parser-only evidence |
| Performance | Repeatable paired baseline/candidate measurements of browser startup, large lists and remote-session behavior; server CPU/memory where affected |
| Deployment | Staged artifact integrity, lab deploy, health checks, rollback and preservation of configuration/data |

Run security behavior tests in controlled local/lab fixtures. Use synthetic data. Report actual executed tests, failures, skips, tool versions, scope and limitations. Mandatory tests must pass; NOT_RUN, missing evidence and unresolved required failures block qualification. Inapplicable checks require explicit justification. No fabricated counts or claimed exhaustive testing.

## Performance and compatibility

Measure before setting an acceptance threshold; agree the threshold before promoting a candidate. Preserve upstream API/ABI and existing configuration unless a separately approved migration requires change. No blanket removal of supported functionality. Test the same WAR with GHE disabled and enabled; verify that disabled mode reproduces the baseline within agreed tolerances. Test supported browsers and deployment topology; an isolated unit test cannot establish production compatibility.

## Status and promotion

Use PROPOSED, CANDIDATE, QUALIFIED, INTEGRATED and SUPERSEDED for patch lifecycle. FAILED/NOT_RUN/PARTIAL evidence cannot imply QUALIFIED. Record an explicit qualification decision. Keep source branches immutable after acceptance, correct candidates in revision branches, and promote only verified changes. No automatic release or stable-branch update from experimental work. Follow [release model](../RELEASE-MODEL.md) for official releases.

Existing candidate builds and previous tests retain their original scope; they do not retroactively meet this contract. See [patch registry](GHE-PATCH-REGISTRY.md).
