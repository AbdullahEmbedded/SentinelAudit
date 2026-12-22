export declare const RULES: Readonly<{
  PIN: 'SA-DF-CAND-02';
  SECRET: 'SA-DF-CAND-03';
  MODE: 'SA-DF-CAND-04';
  ADD: 'SA-DF-CAND-05';
}>;

export declare const LIMITS: Readonly<{
  bytes: number;
  lines: number;
  logical: number;
  instructions: number;
}>;

export interface DockerfileExpansionFinding {
  key: string;
  ruleId: string;
  title: string;
  line: number;
  stage: number;
  variant: string;
  severity: string;
  confidence: string;
  remediation: string;
  provenance: string;
  evidence: string;
}

export interface DockerfileExpansionDiagnostic {
  code: string;
  line?: number;
}

export interface DockerfileExpansionCoverage {
  ruleId: string;
  status: 'partial' | 'evaluated-supported-subset' | 'not-applicable';
}

export interface DockerfileExpansionResult {
  findings: DockerfileExpansionFinding[];
  coverage: DockerfileExpansionCoverage[];
  diagnostics: DockerfileExpansionDiagnostic[];
  analysisStatus: 'partial' | 'supported-subset-only';
}

export declare function scanDockerfileExpansion(text: string): DockerfileExpansionResult;
