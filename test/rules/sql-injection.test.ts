import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { astPass } from "../../src/stages/ast-pass.js";
import { sqlInjectionRule } from "../../src/rules/injection/sql-injection.js";
import { buildFileContext } from "../../src/utils/file-context.js";
import type { ScannableFile } from "../../src/types.js";
import path from "node:path";

const FIXTURES_DIR = path.resolve(__dirname, "../fixtures");

function makeFile(relativePath: string, language: "javascript" | "python"): ScannableFile {
  return {
    path: path.join(FIXTURES_DIR, relativePath),
    relativePath,
    language,
    context: buildFileContext(relativePath, language),
  };
}

describe("VC-001: SQL Injection", () => {
  // Python detection (regex-based)
  it("catches Python f-string SQL injection", async () => {
    const files = [makeFile("python/sql-injection/vulnerable-fstring.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.every((f) => f.ruleId === "VC-001")).toBe(true);
  });

  it("catches Python .format() SQL injection", async () => {
    const files = [makeFile("python/sql-injection/vulnerable-format.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("catches Python %-format SQL injection", async () => {
    const files = [makeFile("python/sql-injection/vulnerable-percent.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("catches the 'almost right' ORDER BY variant", async () => {
    const files = [makeFile("python/sql-injection/vulnerable-almost-right-orderby.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  // Python negatives
  it("ignores Python parameterized queries", async () => {
    const files = [makeFile("python/sql-injection/safe-parameterized.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores Python ORM filter calls", async () => {
    const files = [makeFile("python/sql-injection/safe-orm-filter.py", "python")];
    const findings = await fastPass(files, [sqlInjectionRule]);
    expect(findings.length).toBe(0);
  });

  // JS detection (AST-based)
  it("catches JS template literal SQL injection via AST", async () => {
    const files = [makeFile("javascript/sql-injection/vulnerable-template-literal.js", "javascript")];
    const fastFindings = await fastPass(files, [sqlInjectionRule]);
    const astFindings = await astPass(files, [sqlInjectionRule], fastFindings);
    const allFindings = [...fastFindings, ...astFindings];
    expect(allFindings.length).toBeGreaterThanOrEqual(2);
  });

  it("ignores JS parameterized queries", async () => {
    const files = [makeFile("javascript/sql-injection/safe-parameterized.js", "javascript")];
    const fastFindings = await fastPass(files, [sqlInjectionRule]);
    const astFindings = await astPass(files, [sqlInjectionRule], fastFindings);
    expect(fastFindings.length + astFindings.length).toBe(0);
  });
});
