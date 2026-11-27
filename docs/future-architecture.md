# SentinelAudit — Future Architecture & Scanner Integration Plan

## 1. Modular Scanner Adapter Design

SentinelAudit is architected around an extensible scanner adapter abstraction defined in `@sentinelaudit/contracts`:

```typescript
export interface ScannerAdapter {
  id: string;
  name: string;
  category: ScannerCategory;
  available: boolean;
  supportedTechnologies: string[];
  scan(target: ScanTarget): Promise<ScanResult>;
}
```

## 2. Planned Security Scanners & Categorization

### A. Static Application Security Testing (SAST)
- **Semgrep**: Rule-based fast AST scanning across Python, JavaScript, TypeScript, PHP, Java, Go.

### B. Secrets Detection
- **Gitleaks**: High-entropy and pattern-based secret scanning in repositories and uploaded source trees.

### C. Software Composition Analysis (SCA)
- **Trivy**: Comprehensive container and filesystem dependency scanning.
- **OSV-Scanner**: Official Google vulnerability database scanner for open-source dependencies.
- **npm audit**: Ecosystem-specific dependency advisory audit.

### D. Dynamic Application Security Testing (DAST)
- **OWASP ZAP**: Automated active and passive web vulnerability scanning for live web applications.

### E. Network and Service Discovery
- **Nmap**: Port scanning, service detection, and OS fingerprinting (strictly scoped to authorized targets).

### F. Local AI Integration
- **Ollama**: Local LLM execution (`llama3`, `qwen2.5-coder`, `deepseek-coder`) for vulnerability explanations and automated code fix recommendations without cloud data leakage.

## 3. Safe Execution & Remediation Pipeline (Phases 2 & 3)

1. **Quarantine Sandbox**: Extraction into an isolated container / ephemeral sandboxed volume with no network access during static scans.
2. **Finding Aggregation**: Normalizing findings into standard `VulnerabilityFinding` models with CVSS scoring.
3. **Fix Generation**: Automated generation of unified diff patches for detected vulnerabilities.
4. **Human-in-the-Loop Approval**: Visual diff preview with one-click user authorization before applying any changes.
5. **Retest**: Re-running the respective scanner against the modified working copy to verify remediation.
