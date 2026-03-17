import type { Finding, Severity } from "../types.js";

const AUTH_INDICATORS =
  /\b(auth|login|signup|register|password|credential|token|session|jwt|oauth|verify|authenticate)\b/i;
const PAYMENT_INDICATORS =
  /\b(pay|charge|bill|invoice|stripe|checkout|purchase|order|transfer|transaction|refund)\b/i;
const ADMIN_INDICATORS =
  /\b(admin|superuser|root|manage|dashboard|internal)\b/i;
const TEST_FILE_PATTERN = /\b(test|spec|__tests__)\b/;
const READ_ONLY_PATTERN = /\b(get|read|fetch|list|show|display|view)\b/i;

const SEVERITY_VALUES: Record<Severity, number> = {
  critical: 10,
  high: 8,
  medium: 5,
  low: 2,
};

function scoreSeverity(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

export function applySeverityContext(finding: Finding): Finding {
  let score = SEVERITY_VALUES[finding.baseSeverity];

  const contextText = finding.codeSnippet + " " + finding.file;

  if (AUTH_INDICATORS.test(contextText)) score *= 1.5;
  if (PAYMENT_INDICATORS.test(contextText)) score *= 1.5;
  if (ADMIN_INDICATORS.test(contextText)) score *= 1.3;
  if (TEST_FILE_PATTERN.test(finding.file)) score *= 0.3;
  if (READ_ONLY_PATTERN.test(contextText) && !AUTH_INDICATORS.test(contextText)) {
    score *= 0.7;
  }

  score = Math.min(score, 10);

  const newSeverity = scoreSeverity(score);

  return {
    ...finding,
    severity: newSeverity,
    cvss: Math.round(score * 10) / 10,
  };
}
