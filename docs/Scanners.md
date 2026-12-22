# Security tool scope

The core repository contains scanner interfaces, normalization, isolation controls and Gitleaks integration source. See apps/api/src/modules/scanners. Adapter code and test fixtures do not establish a qualified executable. Gitleaks corrective qualification is pending. OSV-Scanner, Semgrep and Trivy are unavailable for hosted execution.

The university service uses synthetic findings and remediation. Never launch a scanner, accept private uploads or connect to user targets in that service. Future enablement requires independently checked binary provenance, isolation, resource limits, redaction and controlled fixture results.