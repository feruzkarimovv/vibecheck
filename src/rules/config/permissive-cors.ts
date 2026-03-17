import type { Rule } from "../../types.js";

export const permissiveCorsRule: Rule = {
  id: "VC-048",
  name: "Overly Permissive CORS",
  category: "config",
  severity: "high",
  cwe: ["CWE-942"],
  cvss: 7.5,
  languages: ["python", "javascript", "typescript"],
  description:
    "CORS is configured to allow requests from any origin, exposing the API to cross-origin attacks.",
  whyAiProducesThis:
    "AI models generate cors() with no arguments or origin: '*' because it's the simplest configuration that makes cross-origin requests work. Training data is full of tutorials that use permissive CORS for quick setup.",
  fixSuggestion:
    "Specify allowed origins explicitly. Replace origin: '*' with a list of trusted domains.",
  autoFixable: false,
  relatedPatterns: ["VC-020", "VC-050"],

  regexPatterns: [
    // cors() with no arguments (Express)
    {
      pattern: /\bcors\(\s*\)/,
      language: "javascript",
      confidence: "high",
      extractLine: true,
    },
    // origin: '*'
    {
      pattern: /origin\s*:\s*['"`]\*['"`]/,
      language: "all",
      confidence: "high",
      extractLine: true,
    },
    // origin: true (allows all)
    {
      pattern: /origin\s*:\s*true\b/,
      language: "javascript",
      confidence: "high",
      extractLine: true,
    },
    // Access-Control-Allow-Origin: *
    {
      pattern: /Access-Control-Allow-Origin['"]\s*[,:]\s*['"`]\*['"`]/,
      language: "all",
      confidence: "high",
      extractLine: true,
    },
    // Python: CORS_ALLOW_ALL_ORIGINS = True (Django)
    {
      pattern: /CORS_ALLOW_ALL_ORIGINS\s*=\s*True/,
      language: "python",
      confidence: "high",
      extractLine: true,
    },
    // Python: allow_origins=["*"]
    {
      pattern: /allow_origins\s*=\s*\[\s*["']\*["']\s*\]/,
      language: "python",
      confidence: "high",
      extractLine: true,
    },
  ],

  shouldSkip(context) {
    return context.isTestFile || context.isExampleFile;
  },
};
