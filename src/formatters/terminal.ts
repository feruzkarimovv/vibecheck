import chalk from "chalk";
import type { ScanResult, Finding, Severity } from "../types.js";

function severityIcon(severity: Severity): string {
  switch (severity) {
    case "critical":
    case "high":
      return chalk.red("\u2717");
    case "medium":
      return chalk.yellow("\u26A0");
    case "low":
      return chalk.gray("\u2022");
  }
}

function severityLabel(severity: Severity): string {
  const label = severity.toUpperCase().padEnd(8);
  switch (severity) {
    case "critical":
      return chalk.bgRed.white.bold(` ${label} `);
    case "high":
      return chalk.red.bold(label);
    case "medium":
      return chalk.yellow(label);
    case "low":
      return chalk.gray(label);
  }
}

function formatFinding(finding: Finding): string {
  const lines: string[] = [];
  const icon = severityIcon(finding.severity);
  const label = severityLabel(finding.severity);
  const location = chalk.cyan(`${finding.file}:${finding.line}`);
  const ruleId = chalk.dim(`(${finding.ruleId})`);

  lines.push(`  ${icon} ${label} ${location}  ${ruleId}`);
  lines.push(`    ${finding.ruleName}`);
  lines.push(`    ${chalk.dim(finding.description)}`);

  if (finding.codeSnippet) {
    lines.push("");
    for (const snippetLine of finding.codeSnippet.split("\n")) {
      lines.push(`    ${chalk.dim(snippetLine)}`);
    }
  }

  lines.push("");
  lines.push(`    ${chalk.green("Fix:")} ${finding.fixSuggestion}`);

  return lines.join("\n");
}

const SEPARATOR = chalk.dim("\u2500".repeat(50));

export function formatTerminal(result: ScanResult, quiet: boolean): string {
  const lines: string[] = [];
  const { summary, findings, chains, metadata } = result;
  const duration = (summary.scanDurationMs / 1000).toFixed(1);

  if (quiet) {
    if (findings.length === 0) {
      return `  ${chalk.green("\u2713")} No issues found. Scanned ${summary.filesScanned} files.`;
    }
    const parts = [];
    if (summary.bySeverity.critical > 0)
      parts.push(`${summary.bySeverity.critical} critical`);
    if (summary.bySeverity.high > 0)
      parts.push(`${summary.bySeverity.high} high`);
    if (summary.bySeverity.medium > 0)
      parts.push(`${summary.bySeverity.medium} medium`);
    if (summary.bySeverity.low > 0)
      parts.push(`${summary.bySeverity.low} low`);
    return `  ${summary.findingsCount} findings: ${parts.join(" \u00B7 ")}`;
  }

  lines.push("");
  lines.push(
    `  ${chalk.bold("vibecheck")} v${metadata.version} \u2014 scanning ${summary.filesScanned} files...`
  );
  lines.push("");

  if (findings.length === 0) {
    lines.push(`  ${SEPARATOR}`);
    lines.push(
      `  vibecheck v${metadata.version} \u00B7 Scanned ${summary.filesScanned} files in ${duration}s`
    );
    lines.push("");
    lines.push(`  ${chalk.green("\u2713")} No issues found. Your vibe is clean.`);
    lines.push(`  ${SEPARATOR}`);
    return lines.join("\n");
  }

  for (const finding of findings) {
    lines.push(formatFinding(finding));
    lines.push("");
  }

  // Summary footer
  lines.push(`  ${SEPARATOR}`);
  lines.push(
    `  vibecheck v${metadata.version} \u00B7 Scanned ${summary.filesScanned} files in ${duration}s`
  );
  lines.push("");

  const parts = [];
  if (summary.bySeverity.critical > 0)
    parts.push(`${summary.bySeverity.critical} critical`);
  if (summary.bySeverity.high > 0)
    parts.push(`${summary.bySeverity.high} high`);
  if (summary.bySeverity.medium > 0)
    parts.push(`${summary.bySeverity.medium} medium`);
  if (summary.bySeverity.low > 0)
    parts.push(`${summary.bySeverity.low} low`);

  lines.push(
    `  ${summary.findingsCount} findings: ${parts.join(" \u00B7 ")}`
  );

  if (chains.length > 0) {
    lines.push("");
    lines.push(
      `  ${chains.length} pattern chain${chains.length > 1 ? "s" : ""} detected:`
    );
    for (const chain of chains) {
      const ruleIds = chain.findings.map((f) => f.ruleId).join(" + ");
      lines.push(`    \u26A1 "${chain.name}" \u2014 ${ruleIds}`);
    }
  }

  lines.push(`  ${SEPARATOR}`);

  return lines.join("\n");
}
