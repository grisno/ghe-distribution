# GHE Patch Registry

GHE Security Architecture v1.0 | 2026-12-10  
Status: architecture baseline; implementation and qualification tracked separately.

MUST denotes a mandatory contract requirement. Pending implementation choices do not weaken these requirements. See [release model](../RELEASE-MODEL.md).

## Branch contract

Source repositories maintain independent cumulative patch sequences. Global numeric identifiers are unique across client/server; a patch inherits the preceding accepted change in its own repository, not a commit from another repository. Cross-repository dependencies are explicitly pinned by distribution. Preserve existing branch identities; revisions use -r2, -r3, etc. Do not force-push, renumber or silently repurpose an existing patch. No pull request or stable branch promotion is required to register a candidate.

## Existing candidates

Branch heads checked on 2026-12-10. These identities are not qualification results or proof of equivalence to any historical archive.

Server baseline ghe/patch: `d1aa494679c01cb34ed9bcb7e14c449c83447624`.
Client baseline ghe/patch: `8b203bcb9c0afcab3c9488fbc4a93c0c7daddca8`.

| ID | Repository | Purpose | Commit | Status |
|---|---|---|---|---|
| 0001 | server | Parser checked length | `f33c7e4a9436e3c676a7313bb53d7148bd01bd45` | CANDIDATE |
| 0002 | server | Parser UTF-8 | `a27fbaa150e6b5195d99329540bdde8b3e624466` | CANDIDATE |
| 0003 | server | guacd TLS policy | `3cf04b4480839021ea9fdf29313068f1807550c8` | CANDIDATE |
| 0004 | server | Parser cleanup | `796f72ec0cf0097d25be0fa9496a2c5b3688ea71` | CANDIDATE |
| 0005 | server | Parser element boundary | `c52b0f5cabc99a88ece9a929b197326e3aa5b8ad` | CANDIDATE |
| 0006 | server | Parser resume/retire | `51afbbe6681a68a8fc2c23e7cedffd0d6292601f` | CANDIDATE |
| 0007 | server | Relay buffer cleanup | `43b24ee2f53abdf6d2f81389ff73956a3d0c6ff4` | CANDIDATE |
| 0008 | server | Owned sensitive memory | `d153ebccedc103104c9101e78544d744e874f7eb` | CANDIDATE |
| 0009 | server | RDP settings cleanup | `b72ae87f8bd50d974a82e2d719a7b71a92ea8512` | CANDIDATE |
| 0010 | server | SSH settings cleanup | `abaa480bd343d4ec03e9c305d2ca05ee547803d3` | CANDIDATE |
| 0011 | server | VNC settings cleanup | `7269c4c6c44a243fd3f47958bb7531b1b450aef4` | CANDIDATE |
| 0012 | server | Telnet settings cleanup | `0b59b11dc00d383ab6554e7be7f862e2a1474df6` | CANDIDATE |
| 0013 | server | Kubernetes settings cleanup | `5a07b9f557b48cb52b6dffbf20baec6dc7f5fc6b` | CANDIDATE |
| 0014 | server | RDP credential replacement | `5001bf91a3d8b49cc701d3afe3c91b353c09add0` | CANDIDATE |
| 0015 | server | VNC credential replacement | `69ac65a70889bc98c81b5043ec3028990931fd24` | CANDIDATE |
| 0016 | server | SSH user cleanup | `f309e14d9cb77864717684969d6c7b16c03b54c4` | CANDIDATE |
| 0017 | server | SSH key cleanup | `b8c8c07af2e3332903647012a6e311267a094eb9` | CANDIDATE |
| 0018 | client | Explicit AngularJS no-unsafe-eval prototype | `691d25ca7a1b71eb55170f14eed1bc874d5f6118` | CANDIDATE (held) |

Each branch is ghe/patch-NNNN in its respective repository. Server 0017 is cumulative. Client 0018 is held because unconditional CSP mode does not meet the configurable architecture; preserve it as evidence, do not promote it. The next client revision 0018-r2 should start from the verified client baseline and implement configuration-driven initialization; supersession is recorded only after verification.

Distribution hardening candidate: `b884a9229900e8b27ba61e089962b124544018a0`, build run [48429948500](https://github.com/grisno/ghe-distribution/actions/runs/48429948500). Build evidence is not full qualification. Qualification framework reference: `310c6a21050c41a56a837cb5ed5ba9f24fa64627`. No deployment or production acceptance is asserted.

## Next increments (proposed allocation)

| ID | Scope | Dependency |
|---|---|---|
| 0018-r2 | CSP configuration and frontend bootstrap | Client baseline |
| 0019 | AngularJS/MessageFormat CSP compatibility | 0018-r2 |
| 0020 | CSP response policy and report-only | 0019 |
| 0021 | Remaining initial HTTP headers | 0020 |
| 0022 | Global source access and trusted proxy resolution | Verified client line |
| 0023 | User/group and connection/group source policy | 0022 |
| 0024 | Policy administration and persistence | 0023 |
| 0025+ | Remaining HTTP, XSS and access controls | Relevant qualified dependencies |

Allocation is a planning sequence, not a requirement to bundle multiple unrelated changes. Split before committing if a scope cannot be independently reviewed. Additional controls retain their HTTP/ACCESS IDs independent of patch numbers.

Each new registry entry records repository, parent, commit/tree, control IDs, expected files, dependency pins, evidence location and acceptance status. See [qualification](GHE-QUALIFICATION.md).

## Candidate update — 2026-12-10

Client branch `ghe/patch-0018-r2`: commit `05eff5faee5e9a3d79dcebe6e2970416b3bc268c`, tree `1a6d5a4b9048c10d58c3bf26f14cefd901212f92`, parent `8b203bcb9c0afcab3c9488fbc4a93c0c7daddca8`. HTTP-001, CANDIDATE. Implements startup validation of the five initial boolean settings and script/style CSP Report-Only on the existing index.html filter; no frontend change, strict enforcement explicitly rejected. Four JUnit test methods added; build, test execution and deployed behavior NOT_RUN. Configuration disabled by default. This is the first configuration/observation increment, not a complete implementation of 0018-r2 or HTTP-001. AngularJS and MessageFormat integration, additional CSP directives, root/welcome mapping verification and qualification remain pending. See [candidate documentation](https://github.com/grisno/guacamole-client/blob/05eff5faee5e9a3d79dcebe6e2970416b3bc268c/docs/GHE-CSP-0018-r2.md).

## Candidate revision 0018-r3 — 2026-12-10

Client branch `ghe/patch-0018-r3`, commit `24a255b51e10466725e20d3128793e30fc45956e`, tree `6af47ec06d29bb104442a7bc2b3813e50bc2bc44`, parent `05eff5faee5e9a3d79dcebe6e2970416b3bc268c`. HTTP-001, CANDIDATE. Fixes inactive subordinate CSP settings being evaluated when the module is disabled. Local Java 21 isolated validation: 50,000,000 configuration loads per revision (0018-r2 and 0018-r3), 24 valid boolean combinations, eight enforcement rejection cases per revision, zero output discrepancies. The additional disabled-mode regression reproduced on r2 and passed on r3. Production configuration class and Apache boolean parser Git blobs verified; environment/interface/exception dependencies were local test doubles. These are repeated configuration loads, not distinct inputs or complete application tests. Full Maven, JUnit, servlet, browser and release qualification NOT_RUN. Added configurable repeated-load JUnit test and regressions. MessageFormat runtime compatibility remains pending; exact lockfile dependencies inspected (messageformat 1.0.2, messageformat-parser 1.1.0, adapter 2.19.1); local npm dependency retrieval unavailable. No promotion or deployment. [Evidence summary](https://github.com/grisno/guacamole-client/blob/24a255b51e10466725e20d3128793e30fc45956e/docs/GHE-CSP-0018-r3.md).

## Candidate 0019 — 2026-12-10

Client branch `ghe/patch-0019`, commit `d079568b51d9aea58db729547494ccac4d69fdb7`, tree `d11d8975e844c922672593cbdb6171ca1bb26890`, parent `24a255b51e10466725e20d3128793e30fc45956e`. HTTP-001 / HTTP-029, CANDIDATE. Experimental MessageFormat closure evaluator outside the webpack src tree; no activation, no new dependencies. Verified baseline WAR and 13 extension JARs against local evidence manifest (run 48293457066). 13,594 strings inventoried, 13,587 accepted and seven baseline rejections reproduced; 18,491 reference cases, including 5,206 parameterized cases. 50,000,000 repeated evaluations under Node v22.16.0 with string code generation disabled; zero discrepancies on tested values/types or error class. Exact evaluator and harness Git blobs match the tested files. The Angular Translate adapter, merged extensions, custom formatters/branding, unsupported syntax outside the corpus, browser behavior and complete build remain NOT_RUN or unqualified. CSP enforcement remains unavailable. [Candidate evidence](https://github.com/grisno/guacamole-client/blob/d079568b51d9aea58db729547494ccac4d69fdb7/docs/GHE-CSP-0019.md).

## Candidate revision 0019-r2 — 2026-12-10

Client branch `ghe/patch-0019-r2`, commit `596bf7d35f2b50cbeaf2a22e3237e958fbf3d579`, tree `e970ef6a4468d2b547005ca02dac99322ee85dd9`, parent `d079568b51d9aea58db729547494ccac4d69fdb7`. HTTP-001 / HTTP-029, CANDIDATE. Uses original Angular Translate provider's messageFormatConfigurer hook only when the document is marked strict before bootstrap. Production document does not yet emit marker; compatibility and report-only remain unchanged by the hook. Original adapter differential test with cache and sanitizer doubles: 18,491 reference cases, seven baseline rejections, 50,000,000 repeated calls under Node v22.16.0 with string code generation disabled; zero discrepancies, exit 0. Four bootstrap-mode tests and five unsupported option rejection checks pass with doubles. All four changed code/test blobs match local files. Real sanitizer/browser verification blocked by Chromium administrative policy; webpack/Maven, WAR integration, extension interaction and performance qualification remain NOT_RUN. No promotion, deployment or CSP enforcement. [Evidence summary](https://github.com/grisno/guacamole-client/blob/596bf7d35f2b50cbeaf2a22e3237e958fbf3d579/docs/GHE-CSP-0019-r2.md).

## Candidate 0020 — 2026-12-10

Client branch `ghe/patch-0020`, commit `c2a4acb0fd381d608e6cde9f1a3c22c55227c524`, tree `adefa3de85da01ec74a56820889439783e9a4273`, parent `596bf7d35f2b50cbeaf2a22e3237e958fbf3d579`. HTTP-001, CANDIDATE. First increment of 0020: validated generation of 14 configurable CSP source directives, five execution/upgrade switches and derived attribute policies. Report-Only remains the sole active mode; enforcement and unsupported nonce/strict-dynamic/Trusted Types/reporting options reject explicitly. Conservative origin-only grammar and limits documented. Actual Java 21 compilation using reference WAR Guacamole API libraries, with an in-memory Environment proxy. Five processes each executed 10,000,000 deterministic policy renders across 128 reference combinations; zero mismatches; regression checks PASS; combined loop duration 16.980 seconds. Production classes and standalone test Git blobs match tested files. Full Maven/JUnit, servlet, browser and enforcement NOT_RUN. Source validation is exercised by finite regressions, not 50 million distinct source parses. No promotion or deployment. [Evidence summary](https://github.com/grisno/guacamole-client/blob/c2a4acb0fd381d608e6cde9f1a3c22c55227c524/docs/GHE-CSP-0020.md).
