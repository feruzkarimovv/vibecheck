import type { Finding, PatternChain, Severity } from "../types.js";
import path from "node:path";

interface ChainDefinition {
  name: string;
  severity: Severity;
  requiredRules: string[];
  description: string;
}

const CHAIN_DEFINITIONS: ChainDefinition[] = [
  {
    name: "The Unauthenticated Data Breach",
    severity: "critical",
    requiredRules: ["VC-020", "VC-001"],
    description:
      "Unauthenticated endpoint with SQL injection. An attacker can access and exfiltrate data without logging in.",
  },
  {
    name: "The Credential Catastrophe",
    severity: "critical",
    requiredRules: ["VC-018", "VC-021"],
    description:
      "Hardcoded credentials with insecure JWT configuration. Attackers can forge tokens with known secrets.",
  },
  {
    name: "The Supply Chain Bomb",
    severity: "critical",
    requiredRules: ["VC-036", "VC-037"],
    description:
      "Hallucinated package with vulnerable dependencies. Attackers can register fake packages with malicious code.",
  },
  {
    name: "The Client-Side Illusion",
    severity: "high",
    requiredRules: ["VC-020", "VC-048"],
    description:
      "Missing authentication combined with permissive CORS. Any origin can access unprotected endpoints.",
  },
  {
    name: "The XSS Pipeline",
    severity: "high",
    requiredRules: ["VC-012", "VC-023"],
    description:
      "Unsanitized HTML rendering with insecure cookies. XSS leads to complete session hijack.",
  },
];

export function detectChains(findings: Finding[]): PatternChain[] {
  const chains: PatternChain[] = [];
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  for (const def of CHAIN_DEFINITIONS) {
    const allPresent = def.requiredRules.every((r) => ruleIds.has(r));
    if (!allPresent) continue;

    // Get the findings that form this chain
    const chainFindings = findings.filter((f) =>
      def.requiredRules.includes(f.ruleId)
    );

    // Check if chain findings are in the same directory (proximity check)
    const dirs = new Set(
      chainFindings.map((f) => path.dirname(f.file))
    );

    // Allow chain even if in different dirs — chains can span a project
    chains.push({
      name: def.name,
      severity: def.severity,
      findings: chainFindings,
      description: def.description,
    });
  }

  return chains;
}
