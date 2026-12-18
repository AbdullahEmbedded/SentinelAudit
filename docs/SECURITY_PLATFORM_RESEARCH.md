# SentinelAudit security platform research

**ROADMAP-V2 · 15 December 2026 · Strategic research closed for planning**

SentinelAudit is an independently operated, developer-facing website security assessment platform developed as a university cybersecurity project. Its objective is maximum meaningful website security coverage with the minimum necessary number of tools. Prioritize actual assessment capabilities. Implement supporting infrastructure only when necessary for safe, functional and demonstrable integration. Defer enterprise enhancements that do not materially contribute to the core product.

The university provides no infrastructure, software licenses or technical support. Plan independently at $0 additional expenditure. The initial product is invitation-only. Public unrestricted registration, unrestricted target assessment and commercial operation remain unauthorized.

## What the evidence supports

The research considered public documentation and selected implementation references. It did not audit complete repositories, benchmark resource use or establish distribution trust, implementation guarantees or policy compliance. No new scanner artifact was authenticated and no new verifier qualified. Release-specific licensing and dependency closure remain pending for new selections. Live cloud deployment and provider permission remain unestablished.

**Independent acceptance remains 2 of 11 original capabilities plus 1 additional custom capability, 3 total.** General dynamic assessment remains **NOT QUALIFIED**. These counts describe the original register and confer no project completion percentage.

| Accepted scope | Evidence boundary |
|---|---|
| Gitleaks 8.21.2 for secrets and credentials | F.3.19 covers the pinned Windows regular AppContainer path with limitations. Complete filesystem and network isolation were never established. |
| Native HTTP/TLS communication and browser policy | 4.1C.1-R1 covers the project-owned synthetic fixture in the authenticated local profile. SA-HEAD-1.0.0 evaluates limited observations. This gives no authority for arbitrary URLs. |
| Additional offline Dockerfile USER policy | 4.2D.1-R1 covers SA-DF-1.0.0 on authenticated local synthetic text within its documented final-stage grammar. No image build, execution or general container assurance. |

The [implementation ledger](IMPLEMENTATION_STATUS.md) retains the 4.2D-R1 failure and subsequent independent closure of D-R1-01 and D-R1-02. The 4.3A reconciliation counts the corrected capability once. Historical limitations and open observations still apply.

## Architectural lessons

| Public references | Decision for SentinelAudit |
|---|---|
| [secureCodeBox repository](https://github.com/secureCodeBox/secureCodeBox) and [building blocks](https://www.securecodebox.io/docs/architecture/building_block_view/) | Keep scanner definitions, execution, parsing and orchestration separate within existing adapters and workers. Kubernetes would add infrastructure without a demonstrated need. |
| [DefectDojo repository](https://github.com/DefectDojo/django-DefectDojo), [documentation](https://docs.defectdojo.com/) and [issue 12924](https://github.com/DefectDojo/django-DefectDojo/issues/12924) | Separate report ingestion from finding identity and lifecycle decisions. Preserve earlier evidence when correlating results. Require comparable reassessment before closure. The issue is a case reference, no general product guarantee. |
| [OWASP DevGuard](https://owasp.github.io/www-project-devguard/) and [project scanning guide](https://docs.devguard.org/how-to-guides/scanning/scan-your-project/) | Consolidate established engines where they cover distinct needs. Keep structured evidence attributable to each engine. |
| [Aikido open source](https://www.aikido.dev/open-source) and [local scanner](https://www.aikido.dev/code/local-scanner) | Keep execution separable from the central application and give developers actionable remediation tied to local evidence. |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) | Evaluate individual requirements and expose manual review gaps. Avoid aggregate security scores. |

## Provisional portfolio

Selection expresses a planning preference only. No new candidate receives authenticated, acquired, integrated, functional, isolated or independently accepted status. A backup needs its own review and a demonstrated gap in the preferred option.

| Need | Preferred candidate | Reserve or constraint |
|---|---|---|
| Static application security testing | [Opengrep](https://github.com/opengrep/opengrep) | Semgrep CE retains all six documented blockers. |
| Dependency, container and configuration assessment | [Trivy](https://github.com/aquasecurity/trivy) | OSV-Scanner for dependencies remains deferred under Route E. Checkov is a configuration backup. |
| Authorized running websites and APIs | [ZAP](https://github.com/zaproxy/zaproxy) | 4.3B was partial. Gate A passed, B–G were unassessed and H partial. Procedural refusal establishes no technical disqualification. SSLyze only for a justified additional TLS gap. |
| Offline API specification assessment | [Spectral](https://github.com/stoplightio/spectral) | Redocly CLI is the backup. Specification evidence cannot establish runtime behavior. |
| Secrets | Retain Gitleaks | Consider Betterleaks or TruffleHog only if Gitleaks becomes unsuitable. |

Nmap, npm audit, Grype, Hadolint and other overlapping or specialist tools are conditional or deferred. None is a mandatory milestone. 4.3C left Nmap redistribution restricted, integration rights unresolved and authentication, build provenance and component clearance blocked. npm audit retains its Class C, installed dependency, registry disclosure and data-rights constraints.

## One shared trust decision

4.3A found matching public Trivy subject claims but no trusted verification of the archive or embedded rules. The OSV, npm and Nmap records also show why publication and checksums alone cannot settle authentication or build provenance. Each retains its distinct blockers.

The next separately authorized checkpoint should review public records for **one** potential Windows verifier route under [trust policy §§7–9](SOFTWARE_SUPPLY_CHAIN_TRUST_POLICY.md). [Cosign](https://github.com/sigstore/cosign) and its [installation documentation](https://docs.sigstore.dev/cosign/system_config/installation/) are research references. Cosign remains unqualified. No exact trusted Windows distribution or independently authenticated bootstrap route has been established.

Record the distribution identity, independent basis for trust, applicable Class B requirements and missing evidence in a single decision. Stop at a documented feasibility or blocker finding without acquisition, execution or repeated per-scanner reviews. Reopen only for material evidence. The existing narrow verifier bootstrap provision cannot satisfy Class C for a scanner.

A future explicit policy review could compare risk-based authenticated distribution assurance with mandatory authenticated build provenance. This proposal changes no policy and grants no exception or approval. All Class C requirements remain binding, including trusted origin, artifact authentication, integrity, authenticated build provenance and licensing. Preserve private data protection, authorization, scanner-specific isolation, functional qualification and independent acceptance.

## Evidence and reporting requirements for future work

Assign a stable finding identity and record the affected component and each occurrence separately. Preserve assessment scope, input revision, scanner version, ruleset provenance, completion state and historical evidence. Correlate conservatively. Keep ambiguous matches separate and preserve source records when merging duplicates. Optional external report ingestion must label imported provenance and retain the source assessment identity.

Provide remediation guidance and a reliable reassessment history. Require affirmative evidence of a comparable, successful reassessment covering the affected occurrence before confirming resolution. An empty, failed, cancelled, incomplete or differently scoped assessment must never automatically establish remediation. Record risk acceptance and false positives separately from confirmed resolution. Carry the same evidence, limitations and decisions into JSON, Markdown, HTML and PDF. Existing limited exports do not establish this full lifecycle.

## Proposed coverage method

Use OWASP ASVS 5.0.0 as the future requirement baseline. Track implementation progress by delivered functionality, qualification progress by independently evidenced scope, assessment coverage by requirements actually evaluated and finding outcomes by disposition. None substitutes for another.

For each applicable versioned requirement, record scope, evidence and one outcome — **compliant**, **noncompliant**, **manual review required**, **not assessed**, **not applicable** (with justification), or **failed or inconclusive**. Automation cannot establish complete application security verification. Detailed mapping remains future work. No overall security score is inferred.

## Independent operation

Keep the existing Windows computer as the local baseline. The [deployment decision record](cloud-deployment-architecture.md) documents provider sources, the conditional hybrid and independent server alternatives, and the open cost and permission questions. Neither an always-on $0 worker nor Linux isolation has been qualified. Follow the [planning phases](DEVELOPMENT_ROADMAP.md) without changing historical batch identities.
