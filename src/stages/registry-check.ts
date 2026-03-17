import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Finding, Rule, ScannableFile, Dependency } from "../types.js";

function extractNpmDeps(
  content: string,
  filePath: string
): Dependency[] {
  const deps: Dependency[] = [];
  try {
    const pkg = JSON.parse(content);
    const lines = content.split("\n");

    for (const section of ["dependencies", "devDependencies"]) {
      const sectionDeps = pkg[section];
      if (!sectionDeps || typeof sectionDeps !== "object") continue;

      for (const [name, version] of Object.entries(sectionDeps)) {
        // Find line number for this dependency
        let lineNum = 1;
        for (let i = 0; i < lines.length; i++) {
          if (lines[i].includes(`"${name}"`)) {
            lineNum = i + 1;
            break;
          }
        }

        deps.push({
          name,
          version: String(version),
          ecosystem: "npm",
          sourceFile: filePath,
          sourceLine: lineNum,
        });
      }
    }
  } catch {
    // Invalid JSON — skip
  }
  return deps;
}

function extractPipDeps(
  content: string,
  filePath: string
): Dependency[] {
  const deps: Dependency[] = [];
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;

    // Parse: package==1.0.0, package>=1.0.0, package, etc.
    const match = line.match(/^([a-zA-Z0-9_-]+)(?:[>=<~!]+(.+))?$/);
    if (match) {
      deps.push({
        name: match[1],
        version: match[2],
        ecosystem: "pypi",
        sourceFile: filePath,
        sourceLine: i + 1,
      });
    }
  }

  return deps;
}

// Well-known packages that don't need registry check
const BUILTIN_PACKAGES = new Set([
  // Node.js builtins
  "fs", "path", "http", "https", "url", "crypto", "os", "util",
  "stream", "events", "buffer", "child_process", "cluster",
  "net", "tls", "dns", "readline", "zlib", "assert", "querystring",
  "node:fs", "node:path", "node:http", "node:https", "node:url",
  "node:crypto", "node:os", "node:util", "node:stream",
  // Python builtins
  "os", "sys", "json", "re", "math", "datetime", "collections",
  "itertools", "functools", "typing", "pathlib", "subprocess",
  "hashlib", "hmac", "secrets", "random", "logging", "unittest",
  "sqlite3", "csv", "io", "abc", "enum", "dataclasses",
]);

export async function registryCheck(
  files: ScannableFile[],
  rules: Rule[]
): Promise<Finding[]> {
  const registryRules = rules.filter((r) => r.registryCheck);
  if (registryRules.length === 0) return [];

  const allDeps: Dependency[] = [];

  for (const file of files) {
    const basename = path.basename(file.path);

    if (basename === "package.json") {
      try {
        const content = await readFile(file.path, "utf-8");
        const deps = extractNpmDeps(content, file.relativePath);
        allDeps.push(...deps);
      } catch {
        continue;
      }
    }

    if (basename === "requirements.txt") {
      try {
        const content = await readFile(file.path, "utf-8");
        const deps = extractPipDeps(content, file.relativePath);
        allDeps.push(...deps);
      } catch {
        continue;
      }
    }
  }

  // Filter out known packages and deduplicate
  const seen = new Set<string>();
  const uniqueDeps = allDeps.filter((d) => {
    const key = `${d.ecosystem}:${d.name}`;
    if (seen.has(key) || BUILTIN_PACKAGES.has(d.name)) return false;
    seen.add(key);
    return true;
  });

  if (uniqueDeps.length === 0) return [];

  // Run all registry check rules
  const findings: Finding[] = [];
  for (const rule of registryRules) {
    try {
      const ruleFindings = await rule.registryCheck!(uniqueDeps);
      findings.push(...ruleFindings);
    } catch {
      // Registry check failed — degrade gracefully
    }
  }

  return findings;
}
