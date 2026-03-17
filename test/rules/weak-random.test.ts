import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { weakRandomRule } from "../../src/rules/crypto/weak-random.js";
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

describe("VC-025: Insufficiently Random Values", () => {
  it("catches Math.random() in generateToken function", async () => {
    const files = [makeFile("javascript/weak-random/vulnerable-token.js", "javascript")];
    const findings = await fastPass(files, [weakRandomRule]);
    expect(findings.length).toBe(3);
    expect(findings.every((f) => f.ruleId === "VC-025")).toBe(true);
  });

  it("catches random.random() in Python security functions", async () => {
    const files = [makeFile("python/weak-random/vulnerable-token.py", "python")];
    const findings = await fastPass(files, [weakRandomRule]);
    expect(findings.length).toBe(3);
  });

  it("ignores Math.random() in non-security context (shuffleCards, getRandomColor)", async () => {
    const files = [makeFile("javascript/weak-random/safe-non-security.js", "javascript")];
    const findings = await fastPass(files, [weakRandomRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores crypto.randomBytes usage", async () => {
    const files = [makeFile("javascript/weak-random/safe-crypto.js", "javascript")];
    const findings = await fastPass(files, [weakRandomRule]);
    expect(findings.length).toBe(0);
  });

  it("ignores secrets module usage in Python", async () => {
    const files = [makeFile("python/weak-random/safe-secrets.py", "python")];
    const findings = await fastPass(files, [weakRandomRule]);
    expect(findings.length).toBe(0);
  });
});
