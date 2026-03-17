import type { Rule, Finding, Language } from "../../types.js";
import type { Node } from "@babel/types";

const SQL_KEYWORDS = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION)\b/i;

const DB_METHODS = new Set([
  "execute",
  "query",
  "raw",
  "executeQuery",
  "prepare",
  "all",
  "get",
  "run",
]);

function getCodeSnippet(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

function isDbCall(node: Node): { isDb: boolean; methodName: string } {
  if (node.type !== "CallExpression") return { isDb: false, methodName: "" };

  const callee = node.callee;

  // db.query(...), pool.query(...), cursor.execute(...), etc.
  if (
    callee.type === "MemberExpression" &&
    callee.property.type === "Identifier" &&
    DB_METHODS.has(callee.property.name)
  ) {
    return { isDb: true, methodName: callee.property.name };
  }

  return { isDb: false, methodName: "" };
}

function hasTemplateLiteralWithSQL(node: Node): boolean {
  if (node.type !== "TemplateLiteral") return false;
  if (node.expressions.length === 0) return false;

  // Check if quasis contain SQL keywords
  const quasiText = node.quasis.map((q) => q.value.raw).join("");
  return SQL_KEYWORDS.test(quasiText);
}

function hasConcatWithSQL(node: Node, source: string): boolean {
  if (node.type !== "BinaryExpression" || node.operator !== "+") return false;

  // Recursively check if any part contains SQL keywords
  const nodeSource = source.slice(node.start ?? 0, node.end ?? 0);
  return SQL_KEYWORDS.test(nodeSource);
}

export const sqlInjectionRule: Rule = {
  id: "VC-001",
  name: "SQL Injection via String Interpolation",
  category: "injection",
  severity: "critical",
  cwe: ["CWE-89"],
  cvss: 8.8,
  languages: ["python", "javascript", "typescript"],
  description:
    "SQL query constructed using string interpolation with user-controlled input instead of parameterized queries.",
  whyAiProducesThis:
    "AI models reproduce string concatenation for SQL because it appears thousands of times in training data. AI-assisted developers produce SQL injection at 5.1x the rate of unassisted developers (Perry et al. 2023).",
  fixSuggestion:
    "Use parameterized queries with placeholder values. Never interpolate user input into SQL strings.",
  autoFixable: false,
  relatedPatterns: ["VC-020", "VC-040"],

  regexPatterns: [
    // Python: f-string in execute
    { pattern: /\.execute\(\s*f["']/, language: "python", confidence: "high", extractLine: true },
    // Python: % formatting in execute
    { pattern: /\.execute\(\s*["'].*["']\s*%/, language: "python", confidence: "high", extractLine: true },
    // Python: .format() in execute
    { pattern: /\.execute\(\s*["'].*\.format\(/, language: "python", confidence: "high", extractLine: true },
    // Python: string concat in execute
    { pattern: /\.execute\(\s*["'].*["']\s*\+/, language: "python", confidence: "medium", extractLine: true },
    // JS: template literal in query
    { pattern: /\.query\(\s*`[^`]*\$\{/, language: "javascript", confidence: "high", extractLine: true },
    // JS: string concat in query
    { pattern: /\.query\(\s*["'].*\+/, language: "javascript", confidence: "medium", extractLine: true },
    // Python: %-formatting SQL string (may be on separate line from execute)
    { pattern: /["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*%/i, language: "python", confidence: "high", extractLine: true },
    // Django raw() with interpolation
    { pattern: /\.raw\(\s*f["']/, language: "python", confidence: "high", extractLine: true },
    { pattern: /\.raw\(\s*["'].*["']\s*%/, language: "python", confidence: "high", extractLine: true },
    // The "almost right" ORDER BY — parameterized WHERE but interpolated ORDER BY
    {
      pattern: /ORDER\s+BY\s*['"]\s*\+|ORDER\s+BY\s+\{|ORDER\s+BY\s+\$\{/i,
      language: "all",
      confidence: "high",
      extractLine: true,
    },
  ],

  astVisitor(context: unknown, filePath: string, source: string): Finding[] {
    const { ast, traverse, lines } = context as {
      ast: unknown;
      traverse: (ast: unknown, opts: Record<string, unknown>) => void;
      lines: string[];
      language: string;
    };

    const findings: Finding[] = [];

    try {
      traverse(ast, {
        CallExpression(path: { node: Node & { arguments?: Node[]; callee: Node; loc?: { start: { line: number; column: number } } } }) {
          const { node } = path;
          const { isDb } = isDbCall(node);
          if (!isDb) return;

          const args = (node as { arguments?: Node[] }).arguments;
          if (!args || args.length === 0) return;

          const firstArg = args[0];

          // Check for template literal with SQL keywords and expressions
          if (hasTemplateLiteralWithSQL(firstArg)) {
            const line = node.loc?.start.line ?? 1;
            findings.push({
              ruleId: "VC-001",
              ruleName: "SQL Injection via String Interpolation",
              category: "injection",
              file: filePath,
              line,
              column: node.loc?.start.column ?? 0,
              severity: "critical",
              baseSeverity: "critical",
              cvss: 8.8,
              cwe: ["CWE-89"],
              description: "SQL query uses template literal with interpolated values instead of parameterized query.",
              whyAiProducesThis: sqlInjectionRule.whyAiProducesThis,
              fixSuggestion: sqlInjectionRule.fixSuggestion,
              codeSnippet: getCodeSnippet(lines, line - 1),
              language: "javascript",
              detectionStage: "ast",
              confidence: "high",
              autoFixable: false,
              relatedPatterns: ["VC-020", "VC-040"],
            });
          }

          // Check for string concatenation with SQL keywords
          if (hasConcatWithSQL(firstArg, source)) {
            const line = node.loc?.start.line ?? 1;
            findings.push({
              ruleId: "VC-001",
              ruleName: "SQL Injection via String Concatenation",
              category: "injection",
              file: filePath,
              line,
              column: node.loc?.start.column ?? 0,
              severity: "critical",
              baseSeverity: "critical",
              cvss: 8.8,
              cwe: ["CWE-89"],
              description: "SQL query uses string concatenation with user input instead of parameterized query.",
              whyAiProducesThis: sqlInjectionRule.whyAiProducesThis,
              fixSuggestion: sqlInjectionRule.fixSuggestion,
              codeSnippet: getCodeSnippet(lines, line - 1),
              language: "javascript",
              detectionStage: "ast",
              confidence: "high",
              autoFixable: false,
              relatedPatterns: ["VC-020", "VC-040"],
            });
          }
        },
      });
    } catch {
      // Parse/traverse failure — skip
    }

    return findings;
  },

  shouldSkip(context) {
    return context.isTestFile || context.isExampleFile;
  },
};
