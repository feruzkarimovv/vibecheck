import type { Rule } from "../../types.js";

export const logInjectionRule: Rule = {
  id: "VC-011",
  name: "Log Injection",
  category: "injection",
  severity: "medium",
  cwe: ["CWE-117"],
  cvss: 5.3,
  languages: ["python", "javascript", "typescript"],
  description:
    "Logger call includes unsanitized user input via string interpolation. Attackers can forge log entries or inject CRLF sequences.",
  whyAiProducesThis:
    "AI models use f-strings and template literals in log statements because it's the most natural way to include variables. 88% of AI-generated code fails log injection prevention (Veracode 2025).",
  fixSuggestion:
    "Use structured logging with separate fields instead of string interpolation. E.g., logger.info('User login', { userId: req.user.id }) or logger.info('User login', extra={'user_id': user_id}).",
  autoFixable: false,
  relatedPatterns: ["VC-040"],

  regexPatterns: [
    // Python: logger with f-string containing request/user data
    {
      pattern: /(?:logger?|logging)\.\w+\(\s*f["'].*\b(request|req|user|input|param|query|body|header|cookie)\b/i,
      language: "python",
      confidence: "medium",
      extractLine: true,
    },
    // Python: logger with %-format containing request data
    {
      pattern: /(?:logger?|logging)\.\w+\(\s*["'].*["']\s*%.*\b(request|req|user|input|param|query|body|header|cookie)\b/i,
      language: "python",
      confidence: "medium",
      extractLine: true,
    },
    // JS: console/logger with template literal containing request data
    {
      pattern: /(?:console|logger?|log)\.\w+\(\s*`[^`]*\$\{.*\b(req|request|user|params|query|body|headers|cookies)\b/i,
      language: "javascript",
      confidence: "medium",
      extractLine: true,
    },
    // JS: console/logger with string concat containing request data
    {
      pattern: /(?:console|logger?|log)\.\w+\(\s*["'].*["']\s*\+\s*\w*\b(req|request|user|params|query|body|headers)\b/i,
      language: "javascript",
      confidence: "medium",
      extractLine: true,
    },
  ],

  shouldSkip(context) {
    return context.isTestFile || context.isExampleFile;
  },
};
