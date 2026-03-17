import { Command } from "commander";
import chalk from "chalk";
import { VERSION } from "./version.js";
import { loadConfig } from "./config/loader.js";
import { runPipeline, getExitCode } from "./scanner/index.js";
import { formatTerminal } from "./formatters/terminal.js";
import { formatJson } from "./formatters/json.js";
import type { Severity } from "./types.js";

const program = new Command();

program
  .name("vibecheck")
  .description("Security scanner for AI-generated code")
  .version(VERSION)
  .argument("[path]", "Directory or file to scan", ".")
  .option("--severity <level>", "Minimum severity: critical, high, medium, low", "medium")
  .option("--json", "Output JSON instead of terminal format")
  .option("--ci", "CI mode: exit code 1 on findings above severity threshold")
  .option("--fix", "Auto-fix patterns that support it")
  .option("--ignore <ids>", "Ignore specific pattern IDs (comma-separated)")
  .option("--config <path>", "Path to .vibecheckrc config file")
  .option("--no-color", "Disable colored output")
  .option("--quiet", "Only output summary line")
  .action(async (targetPath: string, opts: Record<string, unknown>) => {
    try {
      if (opts.color === false || opts.noColor) {
        chalk.level = 0;
      }

      const ignoreList: string[] = typeof opts.ignore === "string"
        ? opts.ignore.split(",").map((s: string) => s.trim())
        : [];

      const config = await loadConfig({
        targetPath,
        severity: opts.severity as Severity,
        json: !!opts.json,
        ci: !!opts.ci,
        fix: !!opts.fix,
        quiet: !!opts.quiet,
        noColor: opts.color === false,
        ignore: ignoreList,
        configPath: opts.config as string | undefined,
      });

      const result = await runPipeline(config);

      if (config.json) {
        console.log(formatJson(result));
      } else {
        console.log(formatTerminal(result, config.quiet));
      }

      if (config.ci) {
        const exitCode = getExitCode(result, config.severity);
        process.exit(exitCode);
      } else if (result.findings.length > 0) {
        process.exit(1);
      }
    } catch (error) {
      console.error(
        chalk.red("Error:"),
        error instanceof Error ? error.message : String(error)
      );
      process.exit(2);
    }
  });

program.parse();
