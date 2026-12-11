export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingStatus = 'open' | 'baselined' | 'suppressed' | 'resolved' | 'needs_verification';
export type ReachabilityState = 'public' | 'authenticated' | 'internal_only' | 'unknown';

export const CATEGORY_CATALOG: Record<number, string> = {
  1: 'Broken Access Control & Authorization Bypasses',
  2: 'Security Misconfigurations & Leaked Secrets / Endpoints',
  3: 'Injection Flaws (XSS, SQL/NoSQL & Command Injection)',
  4: 'Software Supply Chain & Outdated Dependencies',
  5: 'Authentication, Session & Token Weaknesses',
  6: 'SSRF, Unsafe File Uploads & Audit Logging Gaps',
  7: 'Business Logic & Workflow Bypasses',
  8: 'Race Conditions & Exceptional Condition Handling',
  9: 'Cryptographic & Transport Weaknesses',
  10: 'Insecure Deserialization, Data Integrity & CSRF',
};

export interface DiagnosticReport {
  schema_version: '1.0.0';
  tool: {
    name: string;
    version: string;
    mode: 'defensive-static' | 'defensive-hybrid' | 'sample';
  };
  scan_id: string;
  generated_at: string;
  target: {
    name: string;
    root_path: string;
    base_url?: string;
    git_commit?: string;
    git_branch?: string;
  };
  scope: {
    defensive_only: true;
    authorized_targets: string[];
    excluded_paths?: string[];
    analyzers_enabled: string[];
    baseline_path?: string;
  };
  summary: {
    total_findings: number;
    open_findings: number;
    suppressed_findings: number;
    verification_candidates_count: number;
    by_severity: Record<Severity, number>;
    by_category_rank: Record<string, number>;
  };
  findings: Finding[];
}

export interface Finding {
  id: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  description: string;
  category_rank: number;
  category_name: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  analyzer: string;
  location: {
    file?: string;
    start_line?: number;
    end_line?: number;
    endpoint?: string;
    method?: string;
    package?: string;
    version?: string;
  };
  reachability: {
    state: ReachabilityState;
    auth_guard_detected: boolean;
    entrypoint?: string;
    notes?: string;
  };
  evidence: {
    snippet: string;
    redacted: boolean;
    matched_pattern?: string;
    context?: string;
  };
  remediation: {
    summary: string;
    steps: string[];
    cwe?: string[];
    owasp?: string[];
    references?: string[];
  };
  verification: {
    candidate_for_runtime_check: boolean;
    safe_check_type: string;
    steps: string[];
  };
  suppression?: {
    reason?: string;
    approved_by?: string;
    expires_at?: string;
  };
  tags?: string[];
}

export interface BaselineEntry {
  fingerprint: string;
  rule_id: string;
  reason: string;
  approved_by?: string;
}
