import { describe, it, expect } from "vitest";
import { astPass } from "../../src/stages/ast-pass.js";
import { missingAuthRule } from "../../src/rules/auth/missing-auth.js";
import { buildFileContext } from "../../src/utils/file-context.js";
import type { ScannableFile } from "../../src/types.js";
import path from "node:path";

const FIXTURES_DIR = path.resolve(__dirname, "../fixtures");

function makeFile(relativePath: string, language: "javascript"): ScannableFile {
  return {
    path: path.join(FIXTURES_DIR, relativePath),
    relativePath,
    language,
    context: buildFileContext(relativePath, language),
  };
}

describe("VC-020: Missing Authentication on Routes", () => {
  it("catches DELETE route without auth middleware", async () => {
    const files = [makeFile("javascript/missing-auth/vulnerable-no-auth.js", "javascript")];
    const findings = await astPass(files, [missingAuthRule], []);
    const deleteFindings = findings.filter((f) => f.description.includes("DELETE"));
    expect(deleteFindings.length).toBe(1);
  });

  it("catches PUT route without auth middleware", async () => {
    const files = [makeFile("javascript/missing-auth/vulnerable-no-auth.js", "javascript")];
    const findings = await astPass(files, [missingAuthRule], []);
    const putFindings = findings.filter((f) => f.description.includes("PUT"));
    expect(putFindings.length).toBe(1);
  });

  it("catches all sensitive routes without auth", async () => {
    const files = [makeFile("javascript/missing-auth/vulnerable-no-auth.js", "javascript")];
    const findings = await astPass(files, [missingAuthRule], []);
    expect(findings.length).toBe(4);
  });

  it("ignores routes with auth middleware", async () => {
    const files = [makeFile("javascript/missing-auth/safe-with-auth.js", "javascript")];
    const findings = await astPass(files, [missingAuthRule], []);
    expect(findings.length).toBe(0);
  });
});
