import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { hardcodedCredsRule } from "../../src/rules/auth/hardcoded-creds.js";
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

describe("VC-018: Hardcoded Credentials", () => {
  // True positives — MUST detect
  it("catches JS API key patterns (OpenAI, AWS, GitHub, Slack, Stripe)", async () => {
    const files = [makeFile("javascript/hardcoded-creds/vulnerable-api-keys.js", "javascript")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBeGreaterThanOrEqual(5);
    expect(findings.every((f) => f.ruleId === "VC-018")).toBe(true);
    expect(findings.every((f) => f.severity === "critical")).toBe(true);
  });

  it("catches JS high-entropy secret variable assignments", async () => {
    const files = [makeFile("javascript/hardcoded-creds/vulnerable-secret-vars.js", "javascript")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBeGreaterThanOrEqual(3);
  });

  it("catches Python API key patterns", async () => {
    const files = [makeFile("python/hardcoded-creds/vulnerable-api-keys.py", "python")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBeGreaterThanOrEqual(4);
  });

  // True negatives — MUST NOT flag
  it("ignores JS environment variable lookups", async () => {
    const files = [makeFile("javascript/hardcoded-creds/safe-env-vars.js", "javascript")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores JS low-entropy placeholder values", async () => {
    const files = [makeFile("javascript/hardcoded-creds/safe-placeholder.js", "javascript")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores Python environment variable lookups", async () => {
    const files = [makeFile("python/hardcoded-creds/safe-env-vars.py", "python")];
    const findings = await fastPass(files, [hardcodedCredsRule]);
    expect(findings.length).toBe(0);
  });
});
