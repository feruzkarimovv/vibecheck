import { describe, it, expect } from "vitest";
import { execSync } from "node:child_process";
import path from "node:path";

const CLI = path.resolve(__dirname, "../src/cli.ts");
const FIXTURES = path.resolve(__dirname, "fixtures");

function runCli(args: string): { stdout: string; exitCode: number } {
  try {
    const stdout = execSync(`npx tsx ${CLI} ${args}`, {
      encoding: "utf-8",
      cwd: path.resolve(__dirname, ".."),
      timeout: 30000,
    });
    return { stdout, exitCode: 0 };
  } catch (error: unknown) {
    const err = error as { stdout?: string; status?: number };
    return {
      stdout: err.stdout ?? "",
      exitCode: err.status ?? 2,
    };
  }
}

describe("CLI Integration", () => {
  it("exits with 1 when findings exist", () => {
    const { exitCode } = runCli(`${FIXTURES}/javascript/hardcoded-creds/`);
    expect(exitCode).toBe(1);
  });

  it("exits with 0 when no findings above threshold", () => {
    const { exitCode } = runCli(
      `${FIXTURES}/javascript/permissive-cors/ --severity critical`
    );
    expect(exitCode).toBe(0);
  });

  it("outputs valid JSON with --json flag", () => {
    const { stdout } = runCli(
      `${FIXTURES}/javascript/permissive-cors/ --json`
    );
    const parsed = JSON.parse(stdout);
    expect(parsed).toHaveProperty("findings");
    expect(parsed).toHaveProperty("summary");
    expect(parsed).toHaveProperty("metadata");
    expect(Array.isArray(parsed.findings)).toBe(true);
  });

  it("respects --ignore flag", () => {
    const { exitCode } = runCli(
      `${FIXTURES}/javascript/permissive-cors/ --ignore VC-048`
    );
    expect(exitCode).toBe(0);
  });

  it("outputs summary line with --quiet", () => {
    const { stdout } = runCli(
      `${FIXTURES}/javascript/hardcoded-creds/ --quiet`
    );
    expect(stdout).toContain("findings");
  });

  it("shows version with --version", () => {
    const { stdout, exitCode } = runCli("--version");
    expect(exitCode).toBe(0);
    expect(stdout.trim()).toBe("1.0.0");
  });

  it("shows help with --help", () => {
    const { stdout, exitCode } = runCli("--help");
    expect(exitCode).toBe(0);
    expect(stdout).toContain("vibecheck");
    expect(stdout).toContain("--severity");
    expect(stdout).toContain("--json");
  });
});
