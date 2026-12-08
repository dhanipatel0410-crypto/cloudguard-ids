export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface DetectionRule {
  ruleId: string;
  title: string;
  severity: Severity;
  threatScore: number;
  mitreId: string;
  pattern: RegExp;
  logGroups?: string[];
}

export const SIGNATURE_RULES: DetectionRule[] = [
  {
    ruleId: "RULE_SQLI",
    title: "SQL Injection Attempt Detected",
    severity: "CRITICAL",
    threatScore: 94,
    mitreId: "T1190",
    pattern: /(\bunion\b.*\bselect\b|\bor\s+1\s*=\s*1\b|sleep\(\d+\)|benchmark\(|'\s*or\s*'|--\s|;\s*drop\s+table)/i,
  },
  {
    ruleId: "RULE_CMD_INJECTION",
    title: "Remote Command Injection / Reverse Shell Payload",
    severity: "CRITICAL",
    threatScore: 97,
    mitreId: "T1059",
    pattern: /(\/bin\/(ba)?sh|;\s*(cat|wget|curl|nc|bash)\s+|`.*`|\$\(.*\)|bash\s+-i\s+>&\s+\/dev\/tcp)/i,
  },
  {
    ruleId: "RULE_XSS",
    title: "Cross-Site Scripting (XSS) Probe",
    severity: "HIGH",
    threatScore: 78,
    mitreId: "T1190",
    pattern: /(<script|onerror\s*=|onload\s*=|javascript:)/i,
  },
  {
    ruleId: "RULE_PATH_TRAVERSAL",
    title: "Path Traversal / Sensitive File Discovery",
    severity: "HIGH",
    threatScore: 80,
    mitreId: "T1083",
    pattern: /(\.\.\/\.\.\/|\/etc\/passwd|\/etc\/shadow|\/\.env|\/\.git\/config|\/wp-admin|\/phpmyadmin)/i,
  },
  {
    ruleId: "RULE_IAM_ESCALATION",
    title: "Suspicious Root / IAM Privilege Escalation Event",
    severity: "HIGH",
    threatScore: 88,
    mitreId: "T1078",
    pattern: /(ConsoleLogin.*without MFA|AttachUserPolicy.*AdministratorAccess|CreateAccessKey.*root|sudo:\s+.*NOT in sudoers|authentication failure.*uid=0)/i,
  },
];
