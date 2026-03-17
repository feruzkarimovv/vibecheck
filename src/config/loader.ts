import { cosmiconfig } from "cosmiconfig";
import type { ResolvedConfig, Severity, Language } from "../types.js";

const DEFAULT_CONFIG: ResolvedConfig = {
  severity: "medium",
  ignore: [],
  exclude: [],
  languages: ["python", "javascript", "typescript"],
  json: false,
  ci: false,
  quiet: false,
  noColor: false,
  fix: false,
  targetPath: ".",
};

interface FileConfig {
  severity?: string;
  ignore?: string[];
  exclude?: string[];
  languages?: string[];
}

export async function loadConfig(
  cliOptions: Partial<ResolvedConfig>
): Promise<ResolvedConfig> {
  let fileConfig: FileConfig = {};

  try {
    const explorer = cosmiconfig("vibecheck");
    const result = await explorer.search(cliOptions.configPath ?? cliOptions.targetPath ?? ".");
    if (result && !result.isEmpty) {
      fileConfig = result.config as FileConfig;
    }
  } catch {
    // Config file not found or invalid — use defaults
  }

  return {
    ...DEFAULT_CONFIG,
    severity: (cliOptions.severity ?? fileConfig.severity ?? DEFAULT_CONFIG.severity) as Severity,
    ignore: cliOptions.ignore ?? fileConfig.ignore ?? DEFAULT_CONFIG.ignore,
    exclude: [
      ...DEFAULT_CONFIG.exclude,
      ...(fileConfig.exclude ?? []),
      ...(cliOptions.exclude ?? []),
    ],
    languages: (cliOptions.languages ?? fileConfig.languages ?? DEFAULT_CONFIG.languages) as Language[],
    json: cliOptions.json ?? DEFAULT_CONFIG.json,
    ci: cliOptions.ci ?? DEFAULT_CONFIG.ci,
    quiet: cliOptions.quiet ?? DEFAULT_CONFIG.quiet,
    noColor: cliOptions.noColor ?? DEFAULT_CONFIG.noColor,
    fix: cliOptions.fix ?? DEFAULT_CONFIG.fix,
    targetPath: cliOptions.targetPath ?? DEFAULT_CONFIG.targetPath,
    configPath: cliOptions.configPath,
  };
}
