import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { logInjectionRule } from "../../src/rules/injection/log-injection.js";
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

describe("VC-011: Log Injection", () => {
  it("catches Python f-string log injection", async () => {
    const files = [makeFile("python/log-injection/vulnerable-fstring-log.py", "python")];
    const findings = await fastPass(files, [logInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0].ruleId).toBe("VC-011");
  });

  it("catches JS template literal log injection", async () => {
    const files = [makeFile("javascript/log-injection/vulnerable-template-log.js", "javascript")];
    const findings = await fastPass(files, [logInjectionRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("ignores Python structured logging", async () => {
    const files = [makeFile("python/log-injection/safe-structured-log.py", "python")];
    const findings = await fastPass(files, [logInjectionRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores JS structured logging", async () => {
    const files = [makeFile("javascript/log-injection/safe-structured-log.js", "javascript")];
    const findings = await fastPass(files, [logInjectionRule]);
    expect(findings.length).toBe(0);
  });
});
