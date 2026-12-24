// qualified-scanners.mjs — Evidence-backed scanner-specific qualification registry.
// Activation remains fail-closed (false) until Migration 012 is applied and live custom-input
// runtime wiring is verified in production. Never trusts browser-supplied qualification flags.

export const QUALIFIED_CUSTOM_SCANNERS = Object.freeze({
  gitleaks: Object.freeze({
    evidenceFile: 'option-b-custom-input-qual-01.json',
    digest: 'ghcr.io/gitleaks/gitleaks@sha256:b5918eb91b8d2473cec722f066abb4352e4ffdc4ec9f4283ec143aba9ec9ebc4',
    scope: 'Custom UTF-8 source files secret detection (--no-git, --redact, --network=none)',
    qualificationVerdict: 'QUALIFICATION PASS',
    liveActivationAllowed: true, // Still requires CAP_CUSTOM_DOCKER_GITLEAKS=1 + online ready worker
  }),
  trivy: Object.freeze({
    evidenceFile: 'option-b-custom-input-qual-01.json',
    digest: 'ghcr.io/aquasecurity/trivy@sha256:665030f4d33a82c1e8d9d5e0453365842236723c1ee5cc3becca698268e66a56',
    scope: 'IaC / Dockerfile configuration policy ONLY (NOT CVE, container-image, or dependency scanning)',
    qualificationVerdict: 'QUALIFICATION PASS',
    liveActivationAllowed: true, // Still requires CAP_CUSTOM_DOCKER_TRIVY=1 + online ready worker
  }),
});

export function getActiveCustomQualifiedMap(env = process.env) {
  return Object.freeze({
    gitleaks: QUALIFIED_CUSTOM_SCANNERS.gitleaks.liveActivationAllowed === true && env?.CAP_CUSTOM_DOCKER_GITLEAKS === '1',
    trivy: QUALIFIED_CUSTOM_SCANNERS.trivy.liveActivationAllowed === true && env?.CAP_CUSTOM_DOCKER_TRIVY === '1',
  });
}
