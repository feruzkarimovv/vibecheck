import { readFile } from "node:fs/promises";
import _traverse from "@babel/traverse";
import type { Finding, Rule, ScannableFile, Language } from "../types.js";
import { parseJS } from "../parsers/babel-parser.js";

// Handle CJS/ESM interop for @babel/traverse
const traverse = (typeof _traverse === "function" ? _traverse : (_traverse as { default: typeof _traverse }).default) as typeof _traverse;

function getCodeSnippet(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

function deduplicateAgainst(
  newFindings: Finding[],
  existing: Finding[]
): Finding[] {
  const existingKeys = new Set(
    existing.map((f) => `${f.file}:${f.line}:${f.ruleId}`)
  );
  return newFindings.filter(
    (f) => !existingKeys.has(`${f.file}:${f.line}:${f.ruleId}`)
  );
}

export async function astPass(
  files: ScannableFile[],
  rules: Rule[],
  existingFindings: Finding[]
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const astRules = rules.filter((r) => r.astVisitor);

  for (const file of files) {
    // AST pass only for JS/TS (Babel parser)
    if (file.language !== "javascript" && file.language !== "typescript") {
      // For Python, rules rely on regex in fast-pass
      continue;
    }

    let source: string;
    try {
      source = await readFile(file.path, "utf-8");
    } catch {
      continue;
    }

    const isTS = file.language === "typescript";
    const ast = parseJS(source, isTS);
    if (!ast) continue;

    const lines = source.split("\n");

    for (const rule of astRules) {
      if (!rule.languages.includes(file.language as Language)) continue;
      if (rule.shouldSkip?.(file.context)) continue;

      const ruleFindings = rule.astVisitor!(
        { ast, traverse, source, lines, filePath: file.relativePath, language: file.language },
        file.relativePath,
        source
      );
      findings.push(...ruleFindings);
    }
  }

  return deduplicateAgainst(findings, existingFindings);
}
