import type { Rule, RegexPattern, Finding, Language } from "../../types.js";
import { shannonEntropy, ENTROPY_THRESHOLD } from "../../utils/entropy.js";

const API_KEY_PREFIXES: RegexPattern[] = [
  { pattern: /sk-[a-zA-Z0-9]{20,}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /sk-proj-[a-zA-Z0-9]{20,}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /sk-ant-[a-zA-Z0-9]{20,}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /AKIA[0-9A-Z]{16}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /ghp_[a-zA-Z0-9]{36}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /glpat-[a-zA-Z0-9\-_]{20,}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /xoxb-[0-9]+-[a-zA-Z0-9]+/, language: "all", confidence: "high", extractLine: true },
  { pattern: /xoxp-[0-9]+-[a-zA-Z0-9]+/, language: "all", confidence: "high", extractLine: true },
  { pattern: /SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /sk_live_[a-zA-Z0-9]{24,}/, language: "all", confidence: "high", extractLine: true },
  { pattern: /pk_live_[a-zA-Z0-9]{24,}/, language: "all", confidence: "medium", extractLine: true },
];

function extractStringValue(line: string): string | null {
  const match = line.match(/[:=]\s*["']([^"']+)["']/);
  return match ? match[1] : null;
}

function extractFirstStringFromArray(line: string): string | null {
  const match = line.match(/\[\s*["']([^"']+)["']/);
  return match ? match[1] : null;
}

function extractAnyHighEntropyString(line: string): boolean {
  const strings = [...line.matchAll(/["']([^"']{8,})["']/g)];
  return strings.some(([, val]) => shannonEntropy(val) >= ENTROPY_THRESHOLD);
}

const ENV_PATTERNS = [
  /process\.env\b/,
  /os\.environ/,
  /os\.getenv/,
  /ENV\[/,
  /ENV\.fetch/,
];

function isEnvLookup(line: string): boolean {
  return ENV_PATTERNS.some((p) => p.test(line));
}

// Broad secret variable name fragment — case-insensitive, no dot before (prevents obj.password)
const SECRET_VAR_NAMES =
  /(?<!\.)(?:api[_-]?keys?|secret[_-]?keys?|auth[_-]?tokens?|jwt[_-]?secret|private[_-]?keys?|access[_-]?tokens?|client[_-]?secret|database[_-]?url|db[_-]?password|encryption[_-]?keys?|master[_-]?passwords?|credentials?|tokens?[_-]?secret)/i;

// Direct assignment: SECRET_KEY = "value" or SECRET_KEY: "value"
const SECRET_DIRECT_PATTERN =
  /(?<!\.)(?:api[_-]?keys?|secret[_-]?keys?|auth[_-]?tokens?|jwt[_-]?secret|private[_-]?keys?|access[_-]?tokens?|client[_-]?secret|database[_-]?url|db[_-]?password|encryption[_-]?keys?|master[_-]?passwords?|credentials?|tokens?[_-]?secret)\s*[:=]\s*["'][^"']{8,}["']/i;

// Array assignment: MASTER_PASSWORDS = ['value', 'value2']
const SECRET_ARRAY_PATTERN =
  /(?<!\.)(?:api[_-]?keys?|secret[_-]?keys?|auth[_-]?tokens?|jwt[_-]?secret|private[_-]?keys?|access[_-]?tokens?|client[_-]?secret|encryption[_-]?keys?|master[_-]?passwords?|credentials?|tokens?[_-]?secret)\s*[:=]\s*\[/i;

// Separate pattern for password/passwd/pwd — no dot before, not property access
const PASSWORD_VAR_PATTERN =
  /(?<!\.)(?:^|[\s(,{[])(?:password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']/i;

function validateSecretAssignment(line: string): boolean {
  if (isEnvLookup(line)) return false;
  if (/[!=]==?\s*["']/.test(line)) return false;
  const value = extractStringValue(line);
  if (!value) return false;
  return shannonEntropy(value) >= ENTROPY_THRESHOLD;
}

function validateSecretArrayAssignment(line: string): boolean {
  if (isEnvLookup(line)) return false;
  // Must contain at least one high-entropy string literal inside the array
  return extractAnyHighEntropyString(line);
}

const SECRET_VAR_ASSIGNMENT: RegexPattern[] = [
  {
    pattern: SECRET_DIRECT_PATTERN,
    language: "all",
    confidence: "medium",
    extractLine: true,
    validateMatch(line: string): boolean {
      return validateSecretAssignment(line);
    },
  },
  {
    pattern: SECRET_ARRAY_PATTERN,
    language: "all",
    confidence: "medium",
    extractLine: true,
    validateMatch(line: string): boolean {
      return validateSecretArrayAssignment(line);
    },
  },
  {
    pattern: PASSWORD_VAR_PATTERN,
    language: "all",
    confidence: "medium",
    extractLine: true,
    validateMatch(line: string): boolean {
      return validateSecretAssignment(line);
    },
  },
];

// Matches a secret-named variable assigned to an opening bracket (multiline array)
// e.g. "const MASTER_PASSWORDS = ["  or  "MASTER_PASSWORDS = ["
const SECRET_ARRAY_OPEN =
  /(?:const|let|var|export)?\s*(?:(?:api[_-]?keys?|secret[_-]?keys?|auth[_-]?tokens?|jwt[_-]?secret|private[_-]?keys?|access[_-]?tokens?|client[_-]?secret|encryption[_-]?keys?|master[_-]?passwords?|credentials?|tokens?[_-]?secret|db[_-]?passwords?|password|passwd))\s*[:=]\s*\[\s*$/i;

function getCodeSnippetCreds(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

function multilineScanCreds(lines: string[], filePath: string, language: Language): Finding[] {
  const findings: Finding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!SECRET_ARRAY_OPEN.test(line.trim())) continue;
    if (isEnvLookup(line)) continue;

    // Scan next 5 lines for string literals inside the array
    const scanEnd = Math.min(lines.length, i + 6);
    for (let j = i + 1; j < scanEnd; j++) {
      const innerLine = lines[j].trim();

      // Stop at closing bracket
      if (innerLine.startsWith("]")) break;

      // Extract all string literals on this line
      const stringMatches = [...innerLine.matchAll(/["']([^"']{4,})["']/g)];
      for (const [, value] of stringMatches) {
        if (shannonEntropy(value) >= ENTROPY_THRESHOLD) {
          findings.push({
            ruleId: "VC-018",
            ruleName: "Hardcoded Credentials",
            category: "auth",
            file: filePath,
            line: j + 1,
            column: 1,
            severity: "critical",
            baseSeverity: "critical",
            cvss: 9.1,
            cwe: ["CWE-798", "CWE-259"],
            description: "Hardcoded secret or API key found in source code. This will be exposed in version control.",
            whyAiProducesThis: "AI models use placeholder secrets in code examples and often forget to replace them with environment variable references. Training data contains thousands of examples with inline API keys.",
            fixSuggestion: "Move secret to environment variable. Use process.env.SECRET_KEY or os.environ['SECRET_KEY'].",
            codeSnippet: getCodeSnippetCreds(lines, j),
            language,
            detectionStage: "fast-pass",
            confidence: "high",
            autoFixable: false,
            relatedPatterns: ["VC-021", "VC-029"],
          });
        }
      }
    }
  }

  return findings;
}

export const hardcodedCredsRule: Rule = {
  id: "VC-018",
  name: "Hardcoded Credentials",
  category: "auth",
  severity: "critical",
  cwe: ["CWE-798", "CWE-259"],
  cvss: 9.1,
  languages: ["python", "javascript", "typescript"],
  description:
    "Hardcoded secret or API key found in source code. This will be exposed in version control.",
  whyAiProducesThis:
    "AI models use placeholder secrets in code examples and often forget to replace them with environment variable references. Training data contains thousands of examples with inline API keys.",
  fixSuggestion:
    "Move secret to environment variable. Use process.env.SECRET_KEY or os.environ['SECRET_KEY'].",
  autoFixable: false,
  relatedPatterns: ["VC-021", "VC-029"],

  regexPatterns: [...API_KEY_PREFIXES, ...SECRET_VAR_ASSIGNMENT],

  multilineScan: multilineScanCreds,

  shouldSkip(context) {
    if (context.isTestFile || context.isExampleFile) return true;
    if (context.filePath.endsWith(".example")) return true;
    if (context.filePath.includes("fixture")) return true;
    return false;
  },
};
