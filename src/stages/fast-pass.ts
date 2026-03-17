import { readFile } from "node:fs/promises";
import type {
  Finding,
  Rule,
  ScannableFile,
  Language,
  Confidence,
} from "../types.js";
import { isComment } from "../utils/file-context.js";

function getCodeSnippet(lines: string[], lineIndex: number): string {
  const start = Math.max(0, lineIndex - 1);
  const end = Math.min(lines.length, lineIndex + 2);
  return lines
    .slice(start, end)
    .map((l, i) => `${start + i + 1} | ${l}`)
    .join("\n");
}

export async function fastPass(
  files: ScannableFile[],
  rules: Rule[]
): Promise<Finding[]> {
  const findings: Finding[] = [];

  const regexRules = rules
    .filter((r) => r.regexPatterns && r.regexPatterns.length > 0)
    .flatMap((r) =>
      r.regexPatterns!.map((p) => ({ rule: r, pattern: p }))
    );

  for (const file of files) {
    let content: string;
    try {
      content = await readFile(file.path, "utf-8");
    } catch {
      continue;
    }

    const lines = content.split("\n");

    // Run multiline scans (once per file per rule)
    const multilineRules = rules.filter(
      (r) => r.multilineScan && !r.shouldSkip?.(file.context)
    );
    for (const rule of multilineRules) {
      if (!rule.languages.includes(file.language as Language)) continue;
      const mlFindings = rule.multilineScan!(lines, file.relativePath, file.language as Language);
      findings.push(...mlFindings);
    }

    for (const { rule, pattern } of regexRules) {
      if (
        pattern.language !== "all" &&
        pattern.language !== file.language
      ) {
        continue;
      }

      if (rule.shouldSkip?.(file.context)) continue;

      for (let i = 0; i < lines.length; i++) {
        // Reset regex lastIndex for non-global patterns
        const regex = new RegExp(pattern.pattern.source, pattern.pattern.flags);
        if (regex.test(lines[i])) {
          if (isComment(lines[i], file.language)) continue;

          // Optional per-pattern validation (entropy check, function context, etc.)
          if (pattern.validateMatch && !pattern.validateMatch(lines[i], lines, i)) {
            continue;
          }

          findings.push({
            ruleId: rule.id,
            ruleName: rule.name,
            category: rule.category,
            file: file.relativePath,
            line: i + 1,
            column: 1,
            severity: rule.severity,
            baseSeverity: rule.severity,
            cvss: rule.cvss,
            cwe: rule.cwe,
            description: rule.description,
            whyAiProducesThis: rule.whyAiProducesThis,
            fixSuggestion: rule.fixSuggestion,
            codeSnippet: getCodeSnippet(lines, i),
            language: file.language as Language,
            detectionStage: "fast-pass",
            confidence: pattern.confidence,
            autoFixable: rule.autoFixable,
            relatedPatterns: rule.relatedPatterns,
          });
        }
      }
    }
  }

  return findings;
}
