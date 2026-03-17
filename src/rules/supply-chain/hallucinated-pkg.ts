import type { Rule, Finding, Dependency, RegistryResult } from "../../types.js";

const registryCache = new Map<string, RegistryResult>();

async function checkNpmPackage(name: string): Promise<RegistryResult> {
  const cached = registryCache.get(`npm:${name}`);
  if (cached) return cached;

  try {
    const res = await fetch(
      `https://registry.npmjs.org/${encodeURIComponent(name)}`,
      {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(5000),
      }
    );
    const result: RegistryResult = res.status === 404
      ? { name, exists: false }
      : { name, exists: true };
    registryCache.set(`npm:${name}`, result);
    return result;
  } catch {
    const result: RegistryResult = { name, exists: true, skipped: true };
    registryCache.set(`npm:${name}`, result);
    return result;
  }
}

async function checkPypiPackage(name: string): Promise<RegistryResult> {
  const cached = registryCache.get(`pypi:${name}`);
  if (cached) return cached;

  try {
    const res = await fetch(
      `https://pypi.org/pypi/${encodeURIComponent(name)}/json`,
      { signal: AbortSignal.timeout(5000) }
    );
    const result: RegistryResult = res.status === 404
      ? { name, exists: false }
      : { name, exists: true };
    registryCache.set(`pypi:${name}`, result);
    return result;
  } catch {
    const result: RegistryResult = { name, exists: true, skipped: true };
    registryCache.set(`pypi:${name}`, result);
    return result;
  }
}

export const hallucinatedPackageRule: Rule = {
  id: "VC-036",
  name: "Hallucinated Package Name (Slopsquatting Risk)",
  category: "supply-chain",
  severity: "critical",
  cwe: ["CWE-829"],
  cvss: 9.3,
  languages: ["python", "javascript", "typescript"],
  description:
    "A dependency references a package that does not exist in the official registry. This may be an AI hallucination.",
  whyAiProducesThis:
    "LLMs hallucinate plausible package names by blending real package names. ~20% of AI-recommended packages don't exist, and 43% of hallucinated names are repeatable across prompts.",
  fixSuggestion:
    "Verify this package exists. If it doesn't, find the correct package name. Search npm/PyPI directly.",
  autoFixable: false,
  relatedPatterns: ["VC-037", "VC-060"],

  async registryCheck(dependencies: Dependency[]): Promise<Finding[]> {
    const findings: Finding[] = [];
    const CONCURRENCY = 10;

    // Process in batches
    for (let i = 0; i < dependencies.length; i += CONCURRENCY) {
      const batch = dependencies.slice(i, i + CONCURRENCY);
      const results = await Promise.all(
        batch.map(async (dep) => {
          const result = dep.ecosystem === "npm"
            ? await checkNpmPackage(dep.name)
            : await checkPypiPackage(dep.name);
          return { dep, result };
        })
      );

      for (const { dep, result } of results) {
        if (!result.exists && !result.skipped) {
          findings.push({
            ruleId: "VC-036",
            ruleName: this.name,
            category: this.category,
            file: dep.sourceFile,
            line: dep.sourceLine,
            column: 0,
            severity: "critical",
            baseSeverity: "critical",
            cvss: 9.3,
            cwe: ["CWE-829"],
            description: `Package "${dep.name}" does not exist in ${dep.ecosystem}. This may be a hallucinated package name.`,
            whyAiProducesThis: this.whyAiProducesThis,
            fixSuggestion: this.fixSuggestion,
            codeSnippet: `"${dep.name}": "${dep.version ?? "*"}"`,
            language: dep.ecosystem === "npm" ? "javascript" : "python",
            detectionStage: "registry",
            confidence: "high",
            autoFixable: false,
            relatedPatterns: this.relatedPatterns,
          });
        }
      }
    }

    return findings;
  },
};

export function clearRegistryCache(): void {
  registryCache.clear();
}
