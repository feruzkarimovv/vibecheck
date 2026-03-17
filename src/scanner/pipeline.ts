import type {
  Finding,
  PatternChain,
  ResolvedConfig,
  Rule,
  ScanResult,
  Severity,
  ScannableFile,
} from "../types.js";
import { discoverFiles } from "./file-discovery.js";
import { fastPass } from "../stages/fast-pass.js";
import { astPass } from "../stages/ast-pass.js";
import { registryCheck } from "../stages/registry-check.js";
import { applySeverityContext } from "../scoring/severity.js";
import { detectChains } from "../scoring/chains.js";
import { getAllRules } from "../rules/index.js";
import { VERSION } from "../version.js";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const result: Finding[] = [];

  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.ruleId}`;
    if (!seen.has(key)) {
      seen.add(key);
      result.push(f);
    }
  }

  return result;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const severityDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (severityDiff !== 0) return severityDiff;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });
}

function buildSummary(
  findings: Finding[],
  filesScanned: number,
  durationMs: number
): ScanResult["summary"] {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const byCategory: Record<string, number> = {};

  for (const f of findings) {
    bySeverity[f.severity]++;
    byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
  }

  return {
    filesScanned,
    findingsCount: findings.length,
    bySeverity,
    byCategory,
    scanDurationMs: durationMs,
  };
}

export async function runPipeline(config: ResolvedConfig): Promise<ScanResult> {
  const startTime = Date.now();
  const rules = getAllRules();

  // File discovery
  const files = await discoverFiles(config.targetPath, config);
  const sourceFiles = files.filter(
    (f) => !f.relativePath.endsWith(".json") && !f.relativePath.endsWith(".txt") && !f.relativePath.endsWith(".toml")
  );

  // Stage 1: Fast pass (regex)
  const fastPassFindings = await fastPass(sourceFiles, rules);

  // Stage 2: AST pass
  const astFindings = await astPass(sourceFiles, rules, fastPassFindings);

  // Stage 3: Registry check
  const registryFindings = await registryCheck(files, rules);

  // Combine all findings
  let allFindings = [...fastPassFindings, ...astFindings, ...registryFindings];

  // Deduplicate
  allFindings = deduplicateFindings(allFindings);

  // Apply severity context
  allFindings = allFindings.map((f) => applySeverityContext(f));

  // Filter by severity threshold
  const threshold = SEVERITY_ORDER[config.severity];
  allFindings = allFindings.filter(
    (f) => SEVERITY_ORDER[f.severity] >= threshold
  );

  // Filter out ignored rules
  allFindings = allFindings.filter(
    (f) => !config.ignore.includes(f.ruleId)
  );

  // Detect pattern chains
  const chains = detectChains(allFindings);

  // Sort
  allFindings = sortFindings(allFindings);

  const durationMs = Date.now() - startTime;

  return {
    findings: allFindings,
    chains,
    summary: buildSummary(allFindings, sourceFiles.length, durationMs),
    metadata: {
      version: VERSION,
      timestamp: new Date().toISOString(),
      config,
    },
  };
}

export function getExitCode(
  result: ScanResult,
  thresholdSeverity: Severity
): number {
  const threshold = SEVERITY_ORDER[thresholdSeverity];
  const hasAboveThreshold = result.findings.some(
    (f) => SEVERITY_ORDER[f.severity] >= threshold
  );
  return hasAboveThreshold ? 1 : 0;
}
