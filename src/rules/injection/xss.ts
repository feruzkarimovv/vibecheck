import type { Rule, Finding } from "../../types.js";
import type { Node } from "@babel/types";

function getCodeSnippet(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

function makeFinding(
  ruleId: string,
  ruleName: string,
  filePath: string,
  line: number,
  column: number,
  description: string,
  lines: string[],
  cwe: string[]
): Finding {
  return {
    ruleId,
    ruleName,
    category: "injection",
    file: filePath,
    line,
    column,
    severity: "high",
    baseSeverity: "high",
    cvss: 7.5,
    cwe,
    description,
    whyAiProducesThis:
      "AI models generate dangerouslySetInnerHTML and innerHTML assignments because they appear frequently in training data. 86% of AI-generated code fails XSS prevention (Veracode 2025).",
    fixSuggestion:
      "Use safe rendering methods. For React, render text content directly or use a sanitizer like DOMPurify. Never use dangerouslySetInnerHTML with unsanitized user input.",
    codeSnippet: getCodeSnippet(lines, line - 1),
    language: "javascript",
    detectionStage: "ast",
    confidence: "high",
    autoFixable: false,
    relatedPatterns: ["VC-023", "VC-050"],
  };
}

// Safe patterns: CSS-only dangerouslySetInnerHTML (e.g., shadcn/ui chart component)
const CHART_FILE_PATTERN = /\/ui\/chart\.[jt]sx?$/;

function isCssStyleContent(node: Node, lines: string[]): boolean {
  // Check surrounding lines for <style> tag generation or CSS variable patterns
  const line = node.loc?.start.line ?? 1;
  const contextWindow = lines.slice(Math.max(0, line - 5), line + 5).join("\n");
  return (
    /<style/.test(contextWindow) ||
    /--[a-zA-Z][\w-]*\s*:/.test(contextWindow) ||
    /cssVars|cssProperties|themeVars|chartConfig/.test(contextWindow)
  );
}

export const xssRule: Rule = {
  id: "VC-012",
  name: "XSS via dangerouslySetInnerHTML / innerHTML",
  category: "injection",
  severity: "high",
  cwe: ["CWE-79"],
  cvss: 7.5,
  languages: ["javascript", "typescript"],
  description:
    "Potentially unsafe HTML rendering detected. dangerouslySetInnerHTML or innerHTML with non-static content can lead to XSS.",
  whyAiProducesThis:
    "AI models generate dangerouslySetInnerHTML and innerHTML assignments because they appear frequently in training data. 86% of AI-generated code fails XSS prevention (Veracode 2025).",
  fixSuggestion:
    "Use safe rendering methods. For React, render text content directly or use a sanitizer like DOMPurify. Never use dangerouslySetInnerHTML with unsanitized user input.",
  autoFixable: false,
  relatedPatterns: ["VC-023", "VC-050"],

  regexPatterns: [
    // dangerouslySetInnerHTML with non-static content
    {
      pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*\{/,
      language: "javascript",
      confidence: "high",
      extractLine: true,
      validateMatch(_line: string, lines: string[], lineIndex: number): boolean {
        // Skip CSS style injection patterns (e.g., shadcn/ui chart component)
        const contextWindow = lines.slice(Math.max(0, lineIndex - 5), lineIndex + 5).join("\n");
        if (/<style/.test(contextWindow) && /--[\w-]+\s*:/.test(contextWindow)) return false;
        if (/cssVars|cssProperties|themeVars|chartConfig/.test(contextWindow)) return false;
        return true;
      },
    },
    // .innerHTML = variable (not static string — AST handles this better, keep regex for Python/non-AST)
    // document.write with variable — handled by AST for JS
    // Vue v-html directive
    {
      pattern: /v-html\s*=/,
      language: "javascript",
      confidence: "medium",
      extractLine: true,
    },
  ],

  astVisitor(context: unknown, filePath: string, _source: string): Finding[] {
    const { ast, traverse, lines } = context as {
      ast: unknown;
      traverse: (ast: unknown, opts: Record<string, unknown>) => void;
      lines: string[];
    };

    const findings: Finding[] = [];

    try {
      traverse(ast, {
        // React: dangerouslySetInnerHTML={{ __html: expr }}
        JSXAttribute(path: { node: { name: { name?: string }; value: Node | null; loc?: { start: { line: number; column: number } } } }) {
          const { node } = path;
          if (node.name?.name !== "dangerouslySetInnerHTML") return;

          // Check if the value is a static string (safe) or dynamic (unsafe)
          if (node.value && node.value.type === "JSXExpressionContainer") {
            const line = node.loc?.start.line ?? 1;

            // Skip CSS style injection (e.g., <style> with CSS custom properties)
            if (isCssStyleContent(node as unknown as Node, lines)) return;

            findings.push(
              makeFinding(
                "VC-012",
                "XSS via dangerouslySetInnerHTML",
                filePath,
                line,
                node.loc?.start.column ?? 0,
                "dangerouslySetInnerHTML renders raw HTML. If the content includes user input, this enables XSS.",
                lines,
                ["CWE-79"]
              )
            );
          }
        },

        // .innerHTML = ...
        AssignmentExpression(path: { node: Node & { left: Node; right: Node; loc?: { start: { line: number; column: number } } } }) {
          const { node } = path;
          if (
            node.left.type === "MemberExpression" &&
            node.left.property.type === "Identifier" &&
            node.left.property.name === "innerHTML"
          ) {
            // Skip if RHS is a string literal (static HTML)
            if (node.right.type === "StringLiteral") return;

            const line = node.loc?.start.line ?? 1;
            findings.push(
              makeFinding(
                "VC-015",
                "XSS via innerHTML Assignment",
                filePath,
                line,
                node.loc?.start.column ?? 0,
                "innerHTML assignment with dynamic content. Attacker-controlled data can inject scripts.",
                lines,
                ["CWE-79"]
              )
            );
          }
        },

        // document.write(...)
        CallExpression(path: { node: Node & { callee: Node; arguments?: Node[]; loc?: { start: { line: number; column: number } } } }) {
          const { node } = path;
          if (
            node.callee.type === "MemberExpression" &&
            node.callee.object.type === "Identifier" &&
            (node.callee.object as { name: string }).name === "document" &&
            node.callee.property.type === "Identifier" &&
            node.callee.property.name === "write"
          ) {
            const args = (node as { arguments?: Node[] }).arguments ?? [];
            // Skip if argument is a static string
            if (args.length === 1 && args[0].type === "StringLiteral") return;

            const line = node.loc?.start.line ?? 1;
            findings.push(
              makeFinding(
                "VC-012",
                "XSS via document.write",
                filePath,
                line,
                node.loc?.start.column ?? 0,
                "document.write() with dynamic content enables XSS. Use safe DOM manipulation instead.",
                lines,
                ["CWE-79"]
              )
            );
          }
        },
      });
    } catch {
      // Parse/traverse failure — skip
    }

    return findings;
  },

  shouldSkip(context) {
    if (context.isTestFile || context.isExampleFile) return true;
    // shadcn/ui chart component uses dangerouslySetInnerHTML for CSS variables — safe
    if (CHART_FILE_PATTERN.test(context.filePath)) return true;
    return false;
  },
};
