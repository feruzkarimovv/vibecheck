import type { Rule } from "../../types.js";
import {
  SECURITY_FUNCTION_NAMES,
  findEnclosingFunctionName,
} from "../../utils/function-context.js";

function isSecurityContext(lines: string[], lineIndex: number): boolean {
  const functionName = findEnclosingFunctionName(lines, lineIndex);
  return SECURITY_FUNCTION_NAMES.test(functionName);
}

export const weakRandomRule: Rule = {
  id: "VC-025",
  name: "Insufficiently Random Values",
  category: "crypto",
  severity: "high",
  cwe: ["CWE-330"],
  cvss: 7.4,
  languages: ["python", "javascript", "typescript"],
  description:
    "Non-cryptographic random function used in a security-relevant context. Math.random() and random.random() are predictable.",
  whyAiProducesThis:
    "AI models default to the simplest random function available. Math.random() appears in training data far more often than crypto.randomBytes(). CWE-330 is the #1 most common CWE in AI-generated code at 18.15%.",
  fixSuggestion:
    "Use crypto.randomBytes() / crypto.getRandomValues() (JS) or secrets.token_hex() / secrets.token_urlsafe() (Python).",
  autoFixable: false,
  relatedPatterns: ["VC-026", "VC-027"],

  regexPatterns: [
    // JavaScript
    {
      pattern: /Math\.random\s*\(\s*\)/,
      language: "javascript",
      confidence: "medium",
      extractLine: true,
      validateMatch(_line: string, lines: string[], lineIndex: number): boolean {
        return isSecurityContext(lines, lineIndex);
      },
    },
    // Python
    {
      pattern: /\brandom\.(random|randint|choice|randrange|sample|uniform)\s*\(/,
      language: "python",
      confidence: "medium",
      extractLine: true,
      validateMatch(_line: string, lines: string[], lineIndex: number): boolean {
        return isSecurityContext(lines, lineIndex);
      },
    },
  ],

  shouldSkip(context) {
    return context.isTestFile || context.isExampleFile;
  },
};
