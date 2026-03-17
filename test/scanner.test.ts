import { describe, it, expect } from "vitest";
import { runPipeline } from "../src/scanner/pipeline.js";
import type { ResolvedConfig } from "../src/types.js";
import path from "node:path";

const FIXTURES_DIR = path.resolve(__dirname, "fixtures");

function makeConfig(overrides: Partial<ResolvedConfig> = {}): ResolvedConfig {
  return {
    severity: "medium",
    ignore: [],
    exclude: [],
    languages: ["python", "javascript", "typescript"],
    json: false,
    ci: false,
    quiet: false,
    noColor: false,
    fix: false,
    targetPath: FIXTURES_DIR,
    ...overrides,
  };
}

describe("Scanner end-to-end", () => {
  it("discovers and scans all fixture files", async () => {
    const result = await runPipeline(makeConfig());
    expect(result.summary.filesScanned).toBeGreaterThan(10);
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it("finds hardcoded credentials (VC-018)", async () => {
    const result = await runPipeline(makeConfig());
    const credFindings = result.findings.filter((f) => f.ruleId === "VC-018");
    expect(credFindings.length).toBeGreaterThan(0);
  });

  it("finds SQL injection (VC-001)", async () => {
    const result = await runPipeline(makeConfig());
    const sqlFindings = result.findings.filter((f) => f.ruleId === "VC-001");
    expect(sqlFindings.length).toBeGreaterThan(0);
  });

  it("finds XSS vulnerabilities (VC-012/VC-015)", async () => {
    const result = await runPipeline(makeConfig());
    const xssFindings = result.findings.filter((f) =>
      ["VC-012", "VC-015"].includes(f.ruleId)
    );
    expect(xssFindings.length).toBeGreaterThan(0);
  });

  it("finds missing auth (VC-020)", async () => {
    const result = await runPipeline(makeConfig());
    const authFindings = result.findings.filter((f) => f.ruleId === "VC-020");
    expect(authFindings.length).toBeGreaterThan(0);
  });

  it("finds permissive CORS (VC-048)", async () => {
    const result = await runPipeline(makeConfig());
    const corsFindings = result.findings.filter((f) => f.ruleId === "VC-048");
    expect(corsFindings.length).toBeGreaterThan(0);
  });

  it("respects severity threshold", async () => {
    const result = await runPipeline(makeConfig({ severity: "critical" }));
    const nonCritical = result.findings.filter((f) => f.severity !== "critical");
    expect(nonCritical.length).toBe(0);
  });

  it("respects ignore list", async () => {
    const result = await runPipeline(makeConfig({ ignore: ["VC-018", "VC-048"] }));
    const ignoredFindings = result.findings.filter((f) =>
      ["VC-018", "VC-048"].includes(f.ruleId)
    );
    expect(ignoredFindings.length).toBe(0);
  });

  it("provides correct summary counts", async () => {
    const result = await runPipeline(makeConfig());
    const totalBySeverity =
      result.summary.bySeverity.critical +
      result.summary.bySeverity.high +
      result.summary.bySeverity.medium +
      result.summary.bySeverity.low;
    expect(totalBySeverity).toBe(result.summary.findingsCount);
  });

  it("includes scan duration", async () => {
    const result = await runPipeline(makeConfig());
    expect(result.summary.scanDurationMs).toBeGreaterThanOrEqual(0);
  });

  it("includes metadata", async () => {
    const result = await runPipeline(makeConfig());
    expect(result.metadata.version).toBe("1.0.0");
    expect(result.metadata.timestamp).toBeTruthy();
  });
});
