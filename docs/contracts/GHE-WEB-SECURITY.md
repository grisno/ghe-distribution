# GHE Web Security

GHE Security Architecture v1.0 | 2026-12-10  
Status: architecture baseline; implementation and qualification tracked separately.

MUST denotes a mandatory contract requirement. Pending implementation choices do not weaken these requirements. See [release model](../RELEASE-MODEL.md).

## Architecture and scope

This contract is the common source of truth for guacamole-client, guacamole-server and ghe-distribution. Client owns web application security; server owns native protocol and memory security; distribution owns build, evidence and promotion. Nginx retains public TLS, certificates, HSTS and perimeter limits; Tomcat retains container HTTP parsing. Do not duplicate working upstream controls unnecessarily.

All new GHE modules MUST be disabled by default, preserve upstream behavior when disabled, validate their configuration before activation, and never silently downgrade an enabled policy. One WAR MUST support both compatibility and hardened operation. All authorization is enforced server-side.

## HTTP control catalogue

These identifiers designate requirements to inventory and qualify, not claims that Apache lacks a control or that GHE implements it.

| ID | Control | Primary owner |
|---|---|---|
| HTTP-001 | CSP | Client |
| HTTP-002 | Trusted Types | Client |
| HTTP-003 | HSTS | Nginx |
| HTTP-004 | X-Content-Type-Options | Client |
| HTTP-005 | Frame restrictions / clickjacking | Client |
| HTTP-006 | Referrer-Policy | Client |
| HTTP-007 | Permissions-Policy | Client |
| HTTP-008 | COOP | Client |
| HTTP-009 | COEP | Client |
| HTTP-010 | CORP | Client |
| HTTP-011 | CORS | Client |
| HTTP-012 | CSRF protection | Client |
| HTTP-013 | Cookie security | Client / Tomcat |
| HTTP-014 | Token lifecycle | Client |
| HTTP-015 | Cache policy | Client |
| HTTP-016 | Clear-Site-Data | Client |
| HTTP-017 | Subresource integrity | Client |
| HTTP-018 | WebSocket security | Client / Nginx |
| HTTP-019 | HTTP method restrictions | Client / Nginx |
| HTTP-020 | Host and Origin validation | Client / Nginx |
| HTTP-021 | Trusted reverse proxies | Client / Tomcat |
| HTTP-022 | Rate limits | Nginx |
| HTTP-023 | Request size limits | Nginx / Tomcat |
| HTTP-024 | Transfer and download security | Client |
| HTTP-025 | Server information disclosure | Nginx / Tomcat |
| HTTP-026 | Safe HTTP errors | Client |
| HTTP-027 | Safe redirects | Client |
| HTTP-028 | Security event reporting | Client |
| HTTP-029 | Application XSS prevention | Client |
| HTTP-030 | HTTP protocol/framing consistency | Nginx / Tomcat |

## CSP and XSS requirements

- Configure CSP via guacamole.properties. Establish frontend execution mode before AngularJS bootstraps.
- With unsafe-eval disabled, preserve AngularJS expression semantics and MessageFormat translations, including extension translations, locale fallback and branding. Choose precompilation or compatible interpretation based on evidence, not assumptions.
- Independently control script evaluation, inline scripts, inline styles, WebAssembly and resource origins. Document required WebSocket destinations and browser differences.
- If enabled, nonces MUST be cryptographically random and unique per document response. Apply them only to authorized script elements. Strict-dynamic requires a compatible nonce/hash policy.
- Report-only does not replace enforcement and is not evidence that enforcement works. Reporting must be bounded and exclude sensitive session data.
- Nginx and application CSP policies intersect; do not remove existing protection before parity is demonstrated.
- Prefer contextual encoding, safe DOM operations and reviewed trust boundaries. Sanitize only where untrusted HTML is required. Trusted Types policies must not blindly trust strings. Verify browser compatibility.
- Do not silently restore unsafe-eval or accept a weaker profile if an enabled strict mode fails.

## Other HTTP requirements

CORS, CSRF, authentication and authorization are independent. Restrict cross-origin access explicitly. Apply cookie attributes according to actual cookie purpose and authentication flows; audit token storage separately. Protect sensitive responses from caching while retaining safe static resource caching. Validate WebSocket and HTTP tunnel access at the application boundary; preserve reconnect, sharing and termination semantics. Validate Host and Origin against explicit deployment configuration where enabled. Trust forwarded metadata only from configured proxies, with a single authoritative IP resolver. Avoid obsolete HPKP, Expect-CT and legacy XSS filters. Do not use blanket COEP, COOP or cookie restrictions without validating SSO and extensions.

See [configuration](GHE-CONFIGURATION.md), [access policy](GHE-ACCESS-POLICY.md), [qualification](GHE-QUALIFICATION.md) and [patch registry](GHE-PATCH-REGISTRY.md).

## Delivery order

1. Inventory upstream behavior and dependencies; implement configuration and CSP bootstrap.
2. Resolve AngularJS and MessageFormat compatibility, then enforce CSP without unsafe-eval in the lab.
3. Qualify additional headers and XSS controls independently.
4. Implement the central source access policy and administrative integration.
5. Extend HTTP/session controls only after demonstrated need and compatibility.
