# Verification

In a disposable development environment with synthetic fixtures and denied external access, run the README type checks, then use npm test --workspace=apps/api and npm test --workspace=apps/web for workspace suites. Inspect discovery before running. These general commands do not reproduce the historical selection. Never point tests at a real account or shared database.

Run the Google claim and mocked signature cases in tests/google.test.mjs separately from PostgreSQL tests. Check that obsolete routes fail closed. Historical coverage comprised 523 backend, 18 audit management, 381 frontend, two workflow and transaction tests 12 access policy checks and four offline hosting checks. The two integration fixtures in apps/api require isolated Vitest discovery. Stage tests/access.test.mjs beside the assembled release with the same relative paths and use node --test tests/access.test.mjs. tests/disposable.mjs requires an independently supervised local database. It is excluded from routine tests.

## Staging checklist

Use two independent browser profiles plus the owner. Check restricted denial, allowed sign-in, public enrollment, expired and reused Google challenges, owner-only changes, suspension and restoration, expiry and logout. Check that old sessions stay revoked after reconnect. Create synthetic audits and compare findings, remediation, generated files, history and deletion across profiles. Deny cross-account reads, downloads and deletes. Inspect mobile and desktop navigation, dashboard, settings and unavailable tools. Confirm uploads and operational scans remain unavailable. Retain only redacted outcomes. Stop on unexpected data, side effects or permissions.

Keep phase2-test-projects/react-project.zip byte-exact. Inspection case 35 conditionally checks this four-file Windows archive. Confirm it exists before testing to avoid silently missing its assertions.

For the five offline edge cases, copy functions/api/[[path]].js byte-for-byte as edge.mjs beside a disposable copy of tests/edge-offline.test.mjs. Check both hashes and use node --test edge-offline.test.mjs in a separate network-denied process. The parent case is not an additional scenario.

The revised web suite contains 381 cases. Stage tests/Admission45.test.mjs and tests/Transaction46.test.mjs beside the disposable compiled API database modules after runtime copying. Run each separately with node --test. These 20 synthetic cases never belong in the deployed distribution. Run tests/hosting.test.mjs beside the access suite. Do not activate provider clients.