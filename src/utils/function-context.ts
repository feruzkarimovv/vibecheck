export const AUTH_INDICATORS =
  /\b(auth|login|signup|register|password|credential|token|session|jwt|oauth|verify|authenticate)\b/i;

export const PAYMENT_INDICATORS =
  /\b(pay|charge|bill|invoice|stripe|checkout|purchase|order|transfer|transaction|refund)\b/i;

export const ADMIN_INDICATORS =
  /\b(admin|superuser|root|manage|dashboard|internal)\b/i;

export const SECURITY_FUNCTION_NAMES =
  /(token|key|secret|session|password|nonce|salt|hash|auth|csrf|encrypt|decrypt|sign|verify)/i;

export function findEnclosingFunctionName(
  lines: string[],
  targetLine: number
): string {
  for (let i = targetLine - 1; i >= 0; i--) {
    const line = lines[i];
    // Python function
    const pyMatch = line.match(/^\s*(?:async\s+)?def\s+(\w+)/);
    if (pyMatch) return pyMatch[1];
    // JS/TS function declaration
    const jsMatch = line.match(/^\s*(?:async\s+)?function\s+(\w+)/);
    if (jsMatch) return jsMatch[1];
    // JS/TS arrow/method: const name = ... or name(...) {
    const arrowMatch = line.match(/^\s*(?:const|let|var|export)?\s*(\w+)\s*=\s*(?:async\s*)?\(/);
    if (arrowMatch) return arrowMatch[1];
    const methodMatch = line.match(/^\s*(?:async\s+)?(\w+)\s*\([^)]*\)\s*\{/);
    if (methodMatch) return methodMatch[1];
  }
  return "";
}
