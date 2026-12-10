# GHE Configuration

GHE Security Architecture v1.0 | 2026-12-10  
Status: architecture baseline; implementation and qualification tracked separately.

MUST denotes a mandatory contract requirement. Pending implementation choices do not weaken these requirements. See [release model](../RELEASE-MODEL.md).

## Rules

Use the existing guacamole.properties format and namespace ghe-<component>-<property>. Unspecified GHE module switches default to false. Disabled modules preserve upstream behavior. Properties below define the intended interface, not currently supported runtime options. Values in the example are an opt-in laboratory candidate, NOT production defaults or proof of compatibility.

Use strict boolean parsing, explicit enums, bounded numeric values and validated lists. Reject unknown GHE keys when the owning configuration module is available; reject invalid or contradictory enabled settings. Never interpret arbitrary configuration text as an HTTP header. Log effective configuration without secrets. Changes initially require restart; hot reload is not required.

## Initial CSP configuration

```properties
ghe-csp-enabled: true
ghe-csp-report-only: false
ghe-csp-default-src: 'none'
ghe-csp-script-src: 'self'
ghe-csp-unsafe-eval: false
ghe-csp-unsafe-inline-scripts: false
ghe-csp-wasm-unsafe-eval: false
ghe-csp-script-src-attr: 'none'
ghe-csp-script-nonce-enabled: false
ghe-csp-strict-dynamic: false
ghe-csp-style-src: 'self'
ghe-csp-unsafe-inline-styles: true
ghe-csp-img-src: 'self' data: blob:
ghe-csp-font-src: 'self'
ghe-csp-media-src: 'self' blob:
ghe-csp-object-src: 'none'
ghe-csp-worker-src: 'self'
ghe-csp-manifest-src: 'self'
ghe-csp-connect-src: 'self'
ghe-csp-base-uri: 'none'
ghe-csp-form-action: 'self'
ghe-csp-frame-src: 'none'
ghe-csp-frame-ancestors: 'none'
ghe-csp-upgrade-insecure-requests: true
ghe-csp-trusted-types-enabled: false
ghe-csp-trusted-types-policies: ghe-html
ghe-csp-reporting-enabled: false
```

Source directives are space-separated CSP source lists. Boolean switches own unsafe-eval, wasm-unsafe-eval and inline exceptions; reject contradictory raw source lists. Style attribute policy is derived from the inline-style switch in the first increment; add a separate override only if needed. Explicit connect-src WebSocket origins may be required by deployment. Do not assume the candidate list covers all extensions. Nonce/strict-dynamic and Trusted Types remain inactive until independently qualified. Reporting requires an approved destination and limits before activation. In report-only mode the frontend remains compatible and the configured policy is observed, not enforced by GHE. Existing external enforcement remains in effect.

## Additional HTTP modules

```properties
ghe-http-security-enabled: true
ghe-http-x-content-type-options: nosniff
ghe-http-x-frame-options: DENY
ghe-http-referrer-policy: no-referrer
ghe-http-cross-origin-opener-policy: same-origin
ghe-http-cross-origin-embedder-policy: unsafe-none
ghe-http-cross-origin-resource-policy: same-origin
ghe-http-permissions-policy-enabled: false
ghe-http-sensitive-cache-control: no-store
ghe-http-clear-site-data-enabled: false
ghe-http-suppress-error-details: true

ghe-cookie-security-enabled: false
ghe-cookie-secure: true
ghe-cookie-http-only: true
ghe-cookie-same-site: lax

ghe-cors-enabled: false
ghe-cors-allow-credentials: false
ghe-http-origin-validation-enabled: false
ghe-websocket-origin-validation-enabled: false
ghe-websocket-secure-transport-required: false
```

These settings are reserved candidate interfaces for later increments. CORS false means no additional GHE CORS mechanism, not a claim about upstream. Origin validation requires explicit permitted origins. Permissions-Policy requires an explicit capability inventory; do not disable remote audio, clipboard or other supported capabilities by accident. Cookie settings apply only to cookies whose purpose supports them; strict SameSite remains opt-in after SSO validation. Cache controls apply to sensitive responses, not every static resource. X-Frame-Options must agree with frame-ancestors. Additional property definitions will be specified before their implementation.

## Source and proxy configuration

```properties
ghe-source-enabled: true
ghe-source-default-action: deny
ghe-source-allow: 10.10.10.10/32, 192.168.1.0/24
ghe-source-deny: 192.168.1.100/32
ghe-source-log-denied: true

ghe-proxy-enabled: true
ghe-proxy-trusted-sources: 127.0.0.1/32, ::1/128
ghe-proxy-client-ip-header: X-Forwarded-For
```

Addresses are illustrative, not deployment recommendations. Source lists are comma-separated canonical CIDR, default action is allow or deny, explicit deny wins. An empty allowlist with default deny permits no source. Proxy configuration is independent and requires validated ingress topology; never authorize a source merely because a forwarded header exists. See [access semantics](GHE-ACCESS-POLICY.md).

## Keep the first implementation small

No profile abstraction, separate configuration service, new configuration file or hot reload is required. Individual properties are sufficient. Profiles may be added later as documented presets with unambiguous precedence. Each implementation increment MUST define actual typed defaults, supported values, dependencies, invalid combinations and effective behavior before merge. Until then only the module-off default is normative. Future namespaces ghe-xss-*, ghe-csrf-*, ghe-auth-*, ghe-session-*, ghe-access-*, ghe-audit-*, ghe-crypto-*, ghe-memory-* and ghe-isolation-* are reserved, not implemented.
