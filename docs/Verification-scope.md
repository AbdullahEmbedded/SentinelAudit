# University source candidate

The university workflow uses Google identity, owner-only enrollment settings, a private dashboard, synthetic audit scenarios, findings and remediation, history and JSON or Markdown reports. The demonstration does not scan uploaded code or external sites. Enrollment expiry returns the service to restricted mode. It never shuts down the website.

## Verification boundaries

A historical baseline passed 523 API, 18 audit management, 368 frontend, two integration and rollback, 12 access and four hosting cases. A separate backend overlay passed 15 synthetic admission checks and five transaction checks. The combined revised source still requires full verification. Never infer delivery, scanner operation, persistence or production readiness from a mock.

## Build and recovery

Use a clean private snapshot, matching lockfile and an approved toolchain in an isolated environment. Build contracts before API. TypeScript does not emit hosted-pg.mjs or dockerfile-expansion.mjs. Copy both next to their compiled consumers and verify byte identity. Keep the ESM marker inside release. Keep the minimal backend runtime lock distinct from the workspace lock. Build the university web bundle with NODE_ENV=production and VITE_UNIVERSITY=1. Exclude maps, test files, raw data and private settings from the public output. Keep the Function at the same origin. Deny direct backend access without the trusted edge.

Before any source update, privately back up the approved refs, verify a bundle restoration, and record branch checks and provider settings separately. Do not deploy automatically from a review branch. For a failed rollout stop ingress, preserve sanitized diagnostics, restore the compatible application and schema pair, reconcile account changes and invalidate restored sessions and challenges before reopening. Use a forward revert for reviewed source changes. Never rewrite history to hide disclosures.
