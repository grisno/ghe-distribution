# GHE Access Policy Engine

GHE Security Architecture v1.0 | 2026-12-10  
Status: architecture baseline; implementation and qualification tracked separately.

MUST denotes a mandatory contract requirement. Pending implementation choices do not weaken these requirements. See [release model](../RELEASE-MODEL.md).

## Scope

GAPE is a logical policy evaluator within guacamole-client, not a new service. Existing Apache authentication and RBAC remain authoritative. GHE conditions can restrict an existing grant but MUST NOT grant a permission that upstream denies. Start with source IP/CIDR; future attributes use the same decision boundary only when separately specified.

| ID | Requirement |
|---|---|
| ACCESS-001 | Global source access |
| ACCESS-002 | Trusted proxy identity and canonical client address |
| ACCESS-003 | User and user-group source restrictions |
| ACCESS-004 | Connection and connection-group source restrictions |
| ACCESS-005 | Administrative and API operation restrictions |
| ACCESS-006 | Consistent enforcement across REST and HTTP/WebSocket tunnels |
| ACCESS-007 | Authorized policy management, persistence and audit |
| ACCESS-008 | Session lifecycle and policy changes |

## Decision semantics

When enabled, allow only if the existing authorization permits the operation AND every applicable mandatory policy permits it. Evaluate explicit denials before allowances within each policy. An allowlist does not override another policy. A policy without explicit match uses its own default action. Missing optional policies are neutral; unavailable or invalid required policies fail closed. No per-user exception may bypass a mandatory global or group policy.

Global restrictions apply before authentication. Identity-dependent restrictions apply after identity resolution, before privileged action or connection establishment. Include all applicable groups, including inherited groups resolved through the authoritative provider; do not reinterpret upstream group membership. Multiple applicable enabled restrictions intersect. A deny on any applicable level wins. Policy visibility in the UI is not enforcement.

## Network identity

Accept IPv4 and IPv6 CIDR, including /32 and /128. Parse numeric addresses only; no DNS resolution. Require valid prefix lengths and canonical networks (e.g. 10.10.10.0/24); reject host bits in subnet declarations rather than silently broaden access. Normalize IPv4-mapped IPv6 consistently. Address parsing and comparison MUST be deterministic.

Default to the actual peer address. If an explicitly trusted reverse proxy is configured, use a single validated client-address resolver; never trust arbitrary client-provided forwarding headers. Coordinate with Tomcat RemoteIpValve and Nginx so IP resolution is not duplicated. Missing or invalid required forwarding metadata must not become an authorized identity. Test direct access, proxy chains and IPv6.

## Administration and persistence

Global rules live in guacamole.properties. User, group, connection and connection-group policies are managed through the existing administration UI and corresponding authorized server APIs. Persist via supported provider capabilities; stable identity keys must distinguish providers. Read-only providers must not pretend to support writes. Initial persistence target: JDBC; LDAP and other providers require explicit compatibility evidence. No new external policy service or database is required for the initial design. Schema and migration details are implementation decisions. Protect policy administration, audit changes and provide a documented local configuration rollback without automatic bypass.

Evaluate restrictions at authentication, protected actions, new connections and reconnect/share operations. Define bounded handling of active sessions after policy changes before releasing ACCESS-008; do not claim continuous revocation until tested. Record decisions with policy ID, reason, time and minimal necessary identity metadata; never log tokens, passwords or remote session contents.

## First increment and future scope

First implement global source filtering, authoritative IP resolution and tests. Then add user/group and connection/group integration, policy administration and audit. Time windows, MFA strength, session duration, concurrent sessions, clipboard, file transfers, recording, reauthentication and sharing restrictions are future extensions, not commitments to current implementation.

See [configuration](GHE-CONFIGURATION.md) and [qualification](GHE-QUALIFICATION.md).
