import type { Rule, Finding } from "../../types.js";
import type { Node } from "@babel/types";

const SENSITIVE_METHODS = new Set(["delete", "put", "patch", "post"]);
const SENSITIVE_PATH_PATTERNS =
  /(admin|user|account|profile|settings|password|payment|billing|order)/i;
const AUTH_MIDDLEWARE_PATTERNS =
  /(auth|authenticate|authorize|isAuthenticated|requireAuth|ensureAuth|protect|guard|verify|isAdmin|requireLogin|passport)/i;

function getCodeSnippet(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

export const missingAuthRule: Rule = {
  id: "VC-020",
  name: "Missing Authentication on Route",
  category: "auth",
  severity: "critical",
  cwe: ["CWE-306"],
  cvss: 9.1,
  languages: ["javascript", "typescript", "python"],
  description:
    "Route handler for sensitive operation has no authentication middleware.",
  whyAiProducesThis:
    "AI models generate routes without authentication because the prompt asks for functional code, not secure code. The model produces the shortest working solution. 87% of AI-generated PRs had missing authentication (DryRun Security 2026).",
  fixSuggestion:
    "Add authentication middleware before the route handler. For Express: app.delete('/api/users/:id', authMiddleware, handler). For Flask: use @login_required decorator.",
  autoFixable: false,
  relatedPatterns: ["VC-001", "VC-048"],

  regexPatterns: [
    // Python Flask/FastAPI: route without login_required or auth decorator
    // We look for @app.route with DELETE/PUT methods and no auth decorator nearby
    {
      pattern: /^\s*@app\.(route|delete|put|patch|post)\s*\(/,
      language: "python",
      confidence: "low",
      extractLine: true,
      validateMatch(_line: string, lines: string[], lineIndex: number): boolean {
        // Check preceding 3 lines for auth decorators
        for (let i = Math.max(0, lineIndex - 3); i < lineIndex; i++) {
          if (/(login_required|auth_required|requires_auth|permission_required|jwt_required|token_required)/i.test(lines[i])) {
            return false;
          }
        }
        // Only flag if it's a sensitive method or sensitive path
        const line = lines[lineIndex];
        const methodMatch = line.match(/methods\s*=\s*\[([^\]]+)\]/i);
        if (methodMatch) {
          const methods = methodMatch[1].toLowerCase();
          if (/delete|put|patch/.test(methods)) return true;
        }
        if (/\.(delete|put|patch)\s*\(/.test(line)) return true;
        // Check if path looks sensitive
        if (SENSITIVE_PATH_PATTERNS.test(line)) return true;
        return false;
      },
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
        CallExpression(path: { node: Node & { callee: Node; arguments?: Node[]; loc?: { start: { line: number; column: number } } } }) {
          const { node } = path;
          const callee = node.callee;

          // Match: app.get/post/put/delete/patch(path, ...handlers)
          // or router.get/post/put/delete/patch(path, ...handlers)
          if (callee.type !== "MemberExpression") return;
          if (callee.property.type !== "Identifier") return;

          const method = callee.property.name.toLowerCase();
          if (!["get", "post", "put", "delete", "patch"].includes(method)) return;

          // Check the object is something like 'app' or 'router'
          const obj = callee.object;
          if (obj.type !== "Identifier") return;
          if (!/(app|router|server)/.test((obj as { name: string }).name)) return;

          const args = (node as { arguments?: Node[] }).arguments ?? [];
          if (args.length < 2) return;

          // First arg should be the path string
          const pathArg = args[0];
          let routePath = "";
          if (pathArg.type === "StringLiteral") {
            routePath = (pathArg as { value: string }).value;
          } else if (pathArg.type === "TemplateLiteral" && (pathArg as { quasis: Array<{ value: { raw: string } }> }).quasis.length > 0) {
            routePath = (pathArg as { quasis: Array<{ value: { raw: string } }> }).quasis[0].value.raw;
          }

          // Only check sensitive methods or sensitive paths
          const isSensitiveMethod = SENSITIVE_METHODS.has(method);
          const isSensitivePath = SENSITIVE_PATH_PATTERNS.test(routePath);
          if (!isSensitiveMethod && !isSensitivePath) return;

          // Check if any middleware has auth-related name
          // In Express: app.delete('/path', authMiddleware, handler)
          // Middlewares are args between path and the last handler
          const middlewareArgs = args.slice(1, -1);
          const handlerArg = args[args.length - 1];

          const hasAuthMiddleware = middlewareArgs.some((arg) => {
            if (arg.type === "Identifier") {
              return AUTH_MIDDLEWARE_PATTERNS.test((arg as { name: string }).name);
            }
            if (arg.type === "CallExpression" && arg.callee.type === "Identifier") {
              return AUTH_MIDDLEWARE_PATTERNS.test((arg.callee as { name: string }).name);
            }
            if (arg.type === "CallExpression" && arg.callee.type === "MemberExpression") {
              const prop = arg.callee.property;
              if (prop.type === "Identifier") {
                return AUTH_MIDDLEWARE_PATTERNS.test(prop.name);
              }
            }
            return false;
          });

          if (hasAuthMiddleware) return;

          // Also check if handler itself has auth in name
          if (
            handlerArg.type === "Identifier" &&
            AUTH_MIDDLEWARE_PATTERNS.test((handlerArg as { name: string }).name)
          ) {
            return;
          }

          // No auth middleware found on sensitive route
          const line = node.loc?.start.line ?? 1;
          findings.push({
            ruleId: "VC-020",
            ruleName: "Missing Authentication on Route",
            category: "auth",
            file: filePath,
            line,
            column: node.loc?.start.column ?? 0,
            severity: "critical",
            baseSeverity: "critical",
            cvss: 9.1,
            cwe: ["CWE-306"],
            description: `${method.toUpperCase()} ${routePath || "(dynamic)"} route has no authentication middleware. Sensitive operations must require authentication.`,
            whyAiProducesThis: missingAuthRule.whyAiProducesThis,
            fixSuggestion: missingAuthRule.fixSuggestion,
            codeSnippet: getCodeSnippet(lines, line - 1),
            language: "javascript",
            detectionStage: "ast",
            confidence: isSensitiveMethod ? "high" : "medium",
            autoFixable: false,
            relatedPatterns: ["VC-001", "VC-048"],
          });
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
