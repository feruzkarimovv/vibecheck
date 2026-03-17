import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { permissiveCorsRule } from "../../src/rules/config/permissive-cors.js";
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

describe("VC-048: Overly Permissive CORS", () => {
  it("catches cors() with no arguments", async () => {
    const files = [makeFile("javascript/permissive-cors/vulnerable-cors.js", "javascript")];
    const findings = await fastPass(files, [permissiveCorsRule]);
    const corsNoArgs = findings.filter((f) => f.codeSnippet.includes("cors()"));
    expect(corsNoArgs.length).toBeGreaterThanOrEqual(1);
  });

  it("catches origin: '*'", async () => {
    const files = [makeFile("javascript/permissive-cors/vulnerable-cors.js", "javascript")];
    const findings = await fastPass(files, [permissiveCorsRule]);
    const originStar = findings.filter((f) => f.codeSnippet.includes("origin: '*'"));
    expect(originStar.length).toBeGreaterThanOrEqual(1);
  });

  it("catches origin: true", async () => {
    const files = [makeFile("javascript/permissive-cors/vulnerable-cors.js", "javascript")];
    const findings = await fastPass(files, [permissiveCorsRule]);
    const originTrue = findings.filter((f) => f.codeSnippet.includes("origin: true"));
    expect(originTrue.length).toBeGreaterThanOrEqual(1);
  });

  it("catches Django CORS_ALLOW_ALL_ORIGINS = True", async () => {
    const files = [makeFile("python/hardcoded-creds/vulnerable-django-cors.py", "python")];
    const findings = await fastPass(files, [permissiveCorsRule]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("ignores properly configured CORS", async () => {
    const files = [makeFile("javascript/permissive-cors/safe-cors.js", "javascript")];
    const findings = await fastPass(files, [permissiveCorsRule]);
    expect(findings.length).toBe(0);
  });
});
