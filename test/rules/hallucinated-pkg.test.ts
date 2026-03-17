import { describe, it, expect } from "vitest";
import { registryCheck } from "../../src/stages/registry-check.js";
import { hallucinatedPackageRule } from "../../src/rules/supply-chain/hallucinated-pkg.js";
import { buildFileContext } from "../../src/utils/file-context.js";
import type { ScannableFile } from "../../src/types.js";
import path from "node:path";

const FIXTURES_DIR = path.resolve(__dirname, "../fixtures");

function makeFile(relativePath: string): ScannableFile {
  return {
    path: path.join(FIXTURES_DIR, relativePath),
    relativePath,
    language: "javascript",
    context: buildFileContext(relativePath, "javascript"),
  };
}

describe("VC-036: Hallucinated Package Names", () => {
  it("flags packages that don't exist in npm", async () => {
    const files = [makeFile("javascript/hallucinated-pkg/package.json")];
    const findings = await registryCheck(files, [hallucinatedPackageRule]);
    // At least the fake packages should be flagged
    // "react-async-data-hooks", "flask-restful-swagger-3", "node-fetch-retry-enhanced"
    // are very likely to not exist
    const hallucinatedFindings = findings.filter((f) => f.ruleId === "VC-036");
    expect(hallucinatedFindings.length).toBeGreaterThanOrEqual(1);
  }, 30000);

  it("does not flag known packages like express and vitest", async () => {
    const files = [makeFile("javascript/hallucinated-pkg/package.json")];
    const findings = await registryCheck(files, [hallucinatedPackageRule]);
    const flaggedNames = findings.map((f) => {
      const match = f.description.match(/"([^"]+)"/);
      return match?.[1];
    });
    expect(flaggedNames).not.toContain("express");
    expect(flaggedNames).not.toContain("vitest");
  }, 30000);
});
