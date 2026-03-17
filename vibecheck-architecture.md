# VibeCheck — Technical Architecture Document
## Version 1.0 | March 2026

---

## 1. Overview

VibeCheck is a TypeScript CLI tool distributed via npm/npx that scans codebases for vulnerability patterns specific to AI-generated code. It runs a 4-stage detection pipeline (regex → AST → registry → report) and outputs findings to terminal or JSON.

This document is the implementation blueprint. It defines every module, interface, data flow, and decision in enough detail that an AI coding agent or developer can build the entire tool from this spec alone.

---

## 2. Tech Stack Decisions

| Component | Choice | Why |
|-----------|--------|-----|
| **Language** | TypeScript (strict mode) | Type safety for rule definitions, npx distribution, large ecosystem |
| **Runtime** | Node.js ≥ 20 | LTS, native fetch for registry checks, native test runner as fallback |
| **AST parsing** | Tree-sitter via `tree-sitter` + `tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript` | Unified API across languages. Same visitor logic works for Python, JS, TS. Adding Go/Java later = adding a grammar, not rewriting detection. |
| **CLI framework** | `commander` | Lightweight, mature, zero config. Handles args, flags, help generation. |
| **Terminal output** | `chalk` for colors, custom formatter | No heavy framework needed. We control every pixel of output. |
| **Config loading** | `cosmiconfig` | Finds `.vibecheckrc`, `.vibecheckrc.json`, `vibecheck.config.js`, or `package.json` `"vibecheck"` field automatically. |
| **File discovery** | `fast-glob` | Fast, respects gitignore patterns, handles large directories. |
| **Testing** | Vitest | Fast, TypeScript-native, watch mode, snapshot testing for rule output. |
| **Build** | `tsup` | Zero-config TypeScript bundler. Outputs single CJS file for npx compatibility. |
| **Package registry API** | Native `fetch` to npm registry (`https://registry.npmjs.org/`) and PyPI (`https://pypi.org/pypi/{name}/json`) | No dependency needed. Simple existence check + metadata fetch. |

### Tree-sitter Consideration

Tree-sitter requires native binaries. This creates a distribution concern for npx. Mitigation:

- Use `tree-sitter-wasms` — WASM builds of tree-sitter grammars that run in Node.js without native compilation. Slower than native (~3x) but eliminates the `node-gyp` problem entirely.
- If WASM is too slow for large projects, offer an optional `vibecheck-native` package with prebuilt binaries for common platforms.
- **Fallback strategy**: If tree-sitter fails to load, fall back to regex-only mode (Stage 1 only). This degrades detection quality but ensures the tool always runs.

If tree-sitter WASM proves too complex for v1, an acceptable alternative is:
- Python: Use `@babel/parser` in "loose" mode — it can't parse Python but we can use a lightweight custom Python tokenizer/pattern matcher for the v1 Python rules. Most v1 Python patterns (SQL injection, hardcoded creds, weak hashing, Math.random equivalent) are detectable via regex + simple token analysis.
- JS/TS: `@babel/parser` with JSX + TypeScript plugins. This is battle-tested and fast.

**Decision point**: Try tree-sitter WASM first. If it causes distribution headaches in the first 48 hours, fall back to Babel + custom Python tokenizer.

---

## 3. Project Structure

```
vibecheck/
├── src/
│   ├── index.ts                     # npm entry point (exports public API)
│   ├── cli.ts                       # CLI entry: arg parsing, orchestration
│   │
│   ├── scanner/
│   │   ├── index.ts                 # Scanner class — runs the full pipeline
│   │   ├── file-discovery.ts        # Find files, filter by language, respect ignores
│   │   ├── language-detect.ts       # Map file extensions to languages
│   │   └── pipeline.ts              # Orchestrates stages in order
│   │
│   ├── stages/
│   │   ├── fast-pass.ts             # Stage 1: Regex scanning
│   │   ├── ast-pass.ts              # Stage 2: AST analysis
│   │   ├── registry-check.ts        # Stage 3: Package registry verification
│   │   └── types.ts                 # Shared types for stage results
│   │
│   ├── rules/
│   │   ├── index.ts                 # Rule registry — exports all rules
│   │   ├── types.ts                 # Rule interface definition
│   │   ├── injection/
│   │   │   ├── sql-injection.ts     # VC-001, VC-002, VC-003
│   │   │   ├── log-injection.ts     # VC-011
│   │   │   └── xss.ts              # VC-012, VC-015
│   │   ├── auth/
│   │   │   ├── hardcoded-creds.ts   # VC-018
│   │   │   └── missing-auth.ts      # VC-020
│   │   ├── crypto/
│   │   │   └── weak-random.ts       # VC-025
│   │   ├── supply-chain/
│   │   │   └── hallucinated-pkg.ts  # VC-036
│   │   └── config/
│   │       └── permissive-cors.ts   # VC-048
│   │
│   ├── parsers/
│   │   ├── index.ts                 # Parser factory — returns parser for language
│   │   ├── tree-sitter.ts           # Tree-sitter WASM wrapper
│   │   ├── babel-parser.ts          # Fallback: Babel for JS/TS
│   │   └── python-tokenizer.ts      # Fallback: lightweight Python pattern analysis
│   │
│   ├── scoring/
│   │   ├── severity.ts              # Context-aware severity calculation
│   │   └── chains.ts                # Pattern chain detection
│   │
│   ├── formatters/
│   │   ├── terminal.ts              # Pretty terminal output with chalk
│   │   └── json.ts                  # Structured JSON output
│   │
│   ├── config/
│   │   └── loader.ts                # Load .vibecheckrc via cosmiconfig
│   │
│   └── utils/
│       ├── entropy.ts               # Shannon entropy calculation for secret detection
│       ├── file-context.ts          # Determine if code is in test/example/fixture
│       └── function-context.ts      # Determine if code is in auth/payment/admin function
│
├── test/
│   ├── fixtures/                    # Intentionally vulnerable code samples
│   │   ├── python/
│   │   │   ├── sql-injection/
│   │   │   │   ├── vulnerable-concat.py
│   │   │   │   ├── vulnerable-fstring.py
│   │   │   │   ├── vulnerable-orm-raw.py
│   │   │   │   ├── vulnerable-almost-right-orderby.py
│   │   │   │   ├── safe-parameterized.py
│   │   │   │   └── safe-orm-filter.py
│   │   │   ├── hardcoded-creds/
│   │   │   ├── weak-random/
│   │   │   └── ...
│   │   └── javascript/
│   │       ├── sql-injection/
│   │       ├── xss/
│   │       ├── hardcoded-creds/
│   │       ├── permissive-cors/
│   │       └── ...
│   ├── rules/                       # Unit tests per rule
│   │   ├── sql-injection.test.ts
│   │   ├── hardcoded-creds.test.ts
│   │   └── ...
│   ├── stages/                      # Integration tests per stage
│   ├── scanner.test.ts              # End-to-end scanner test
│   └── cli.test.ts                  # CLI integration test
│
├── action/                          # GitHub Action
│   ├── action.yml
│   └── index.ts
│
├── package.json
├── tsconfig.json
├── tsup.config.ts
├── vitest.config.ts
├── .vibecheckrc                     # Dogfood: VibeCheck scans itself
└── README.md
```

---

## 4. Core Interfaces

### 4.1 Finding

The universal output unit. Every stage produces findings in this shape.

```typescript
interface Finding {
  // Identity
  ruleId: string;              // "VC-001"
  ruleName: string;            // "SQL Injection via String Concatenation"
  category: string;            // "injection"

  // Location
  file: string;                // Relative path: "src/api/users.py"
  line: number;                // 1-indexed line number
  column: number;              // 1-indexed column number
  endLine?: number;            // End of vulnerable region
  endColumn?: number;

  // Severity
  severity: Severity;          // "critical" | "high" | "medium" | "low"
  baseSeverity: Severity;      // Before context adjustment
  cvss: number;                // 0.0 - 10.0
  cwe: string[];               // ["CWE-89"]

  // Content
  description: string;         // What the problem is
  whyAiProducesThis: string;   // Why AI generates this pattern
  fixSuggestion: string;       // What to do about it
  codeSnippet: string;         // The offending code (2 lines of context above/below)

  // Metadata
  language: Language;           // "python" | "javascript" | "typescript"
  detectionStage: Stage;        // "fast-pass" | "ast" | "registry"
  confidence: Confidence;       // "high" | "medium" | "low"
  autoFixable: boolean;
  relatedPatterns: string[];    // ["VC-020", "VC-040"] — for chain detection
}

type Severity = "critical" | "high" | "medium" | "low";
type Language = "python" | "javascript" | "typescript" | "go" | "java";
type Stage = "fast-pass" | "ast" | "registry";
type Confidence = "high" | "medium" | "low";
```

### 4.2 Rule

The interface every detection rule implements.

```typescript
interface Rule {
  // Metadata
  id: string;
  name: string;
  category: string;
  severity: Severity;
  cwe: string[];
  cvss: number;
  languages: Language[];
  description: string;
  whyAiProducesThis: string;
  fixSuggestion: string;
  autoFixable: boolean;
  relatedPatterns: string[];

  // Detection — a rule provides one or more of these
  regexPatterns?: RegexPattern[];        // For fast-pass stage
  astVisitor?: ASTVisitorFn;             // For AST stage
  registryCheck?: RegistryCheckFn;       // For registry stage

  // False positive control
  shouldSkip?: (context: FileContext) => boolean;
}

interface RegexPattern {
  pattern: RegExp;
  language: Language | "all";
  confidence: Confidence;
  extractLine: boolean;           // Whether to report the matched line
}

type ASTVisitorFn = (
  tree: SyntaxTree,
  filePath: string,
  source: string
) => Finding[];

type RegistryCheckFn = (
  dependencies: Dependency[]
) => Promise<Finding[]>;

interface FileContext {
  filePath: string;
  isTestFile: boolean;
  isExampleFile: boolean;
  isConfigFile: boolean;
  language: Language;
}
```

### 4.3 ScanResult

The final output of a scan.

```typescript
interface ScanResult {
  findings: Finding[];
  chains: PatternChain[];          // Detected pattern chains
  summary: {
    filesScanned: number;
    findingsCount: number;
    bySeverity: Record<Severity, number>;
    byCategory: Record<string, number>;
    scanDurationMs: number;
  };
  metadata: {
    version: string;
    timestamp: string;
    config: ResolvedConfig;
  };
}

interface PatternChain {
  name: string;                    // "The Unauthenticated Data Breach"
  severity: Severity;              // Escalated severity
  findings: Finding[];             // The findings that form this chain
  description: string;
}
```

---

## 5. Pipeline Implementation Detail

### 5.1 Entry Point (`cli.ts`)

```
Parse CLI args (commander)
    → Load config (.vibecheckrc via cosmiconfig)
    → Merge CLI args over config (CLI wins)
    → Resolve target path
    → Create Scanner instance
    → Run scan
    → Format output (terminal or JSON)
    → Set exit code
```

**Exit code logic:**
```typescript
function getExitCode(result: ScanResult, thresholdSeverity: Severity): number {
  const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
  const threshold = severityOrder[thresholdSeverity];
  const hasAboveThreshold = result.findings.some(
    f => severityOrder[f.severity] >= threshold
  );
  return hasAboveThreshold ? 1 : 0;
}
```

### 5.2 File Discovery (`scanner/file-discovery.ts`)

```typescript
async function discoverFiles(
  targetPath: string,
  config: ResolvedConfig
): Promise<ScannableFile[]> {
  // 1. Use fast-glob to find all files
  const patterns = [
    "**/*.py",
    "**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx",
    "**/*.mjs", "**/*.cjs",
    "**/package.json",        // For dependency analysis (VC-036)
    "**/requirements.txt",    // For dependency analysis (VC-036)
    "**/Pipfile",
    "**/pyproject.toml",
  ];

  const ignorePatterns = [
    "**/node_modules/**",
    "**/.git/**",
    "**/dist/**",
    "**/build/**",
    "**/__pycache__/**",
    "**/venv/**",
    "**/.venv/**",
    "**/vendor/**",
    ...config.exclude,
  ];

  // 2. For each file, determine language + context
  // 3. Mark test/example files for false positive reduction
  // 4. Return sorted by language (so parser can batch)
}
```

### 5.3 Stage 1: Fast Pass (`stages/fast-pass.ts`)

The fast pass runs regex patterns from all rules against raw file content. No parsing, no AST — pure text matching. This is what gives users results in < 2 seconds.

```typescript
async function fastPass(
  files: ScannableFile[],
  rules: Rule[]
): Promise<Finding[]> {
  const findings: Finding[] = [];
  
  // Collect all regex patterns from all rules
  const regexRules = rules
    .filter(r => r.regexPatterns && r.regexPatterns.length > 0)
    .flatMap(r => r.regexPatterns!.map(p => ({ rule: r, pattern: p })));

  for (const file of files) {
    const content = await readFile(file.path, "utf-8");
    const lines = content.split("\n");

    for (const { rule, pattern } of regexRules) {
      // Skip if language doesn't match
      if (pattern.language !== "all" && pattern.language !== file.language) continue;
      
      // Skip if rule says to skip this file context
      if (rule.shouldSkip?.(file.context)) continue;

      // Run regex against each line
      for (let i = 0; i < lines.length; i++) {
        if (pattern.pattern.test(lines[i])) {
          // Check if this line is inside a comment
          if (isComment(lines[i], file.language)) continue;
          
          findings.push(createFinding(rule, file, i + 1, lines[i], pattern.confidence));
        }
      }
    }
  }

  return findings;
}
```

**Which rules use fast-pass:**
| Rule | Regex Patterns |
|------|---------------|
| VC-018 (Hardcoded Creds) | API key prefixes (`sk-`, `AKIA`, `ghp_`, `glpat-`, `xoxb-`), high-entropy strings in assignment to `secret`/`key`/`password`/`token` variables |
| VC-025 (Weak Random) | `Math.random()`, `random.random()`, `random.randint()`, `random.choice()` in security-relevant context |
| VC-048 (Permissive CORS) | `cors()` with no args, `origin: '*'`, `origin: true`, `Access-Control-Allow-Origin: *` |
| VC-011 (Log Injection) | Logger calls with f-strings/template literals containing request data |
| VC-029 (Disabled TLS) | `verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED` |
| VC-049 (Debug Mode) | `debug=True`, `DEBUG = True`, `ALLOWED_HOSTS = ['*']` |

### 5.4 Stage 2: AST Pass (`stages/ast-pass.ts`)

The AST pass parses files into syntax trees and runs rule visitors over them. This catches structural patterns that regex can't.

```typescript
async function astPass(
  files: ScannableFile[],
  rules: Rule[],
  existingFindings: Finding[]    // From fast-pass, to avoid duplicates
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const astRules = rules.filter(r => r.astVisitor);
  
  // Group files by language for parser reuse
  const filesByLanguage = groupBy(files, f => f.language);

  for (const [language, langFiles] of Object.entries(filesByLanguage)) {
    const parser = getParser(language);

    for (const file of langFiles) {
      const source = await readFile(file.path, "utf-8");
      
      let tree;
      try {
        tree = parser.parse(source);
      } catch {
        // Parse failure — skip this file, don't crash
        continue;
      }

      for (const rule of astRules) {
        if (!rule.languages.includes(language as Language)) continue;
        if (rule.shouldSkip?.(file.context)) continue;
        
        const ruleFindings = rule.astVisitor!(tree, file.path, source);
        findings.push(...ruleFindings);
      }
    }
  }

  // Deduplicate against fast-pass findings (same file + line + rule)
  return deduplicateFindings(findings, existingFindings);
}
```

**Which rules use AST:**
| Rule | What AST detects |
|------|-----------------|
| VC-001/002/003 (SQL Injection) | `CallExpression` where callee matches `cursor.execute`, `db.query`, `pool.query`, `connection.execute` etc., and first argument contains `BinaryExpression` (concat), `TemplateLiteral` with expressions, or `CallExpression` to `.format()` |
| VC-012/015 (XSS) | JSX attribute `dangerouslySetInnerHTML` with non-static value; assignment to `.innerHTML` with variable RHS |
| VC-020 (Missing Auth) | Route definitions (`app.get/post/put/delete/patch`) — collect all routes, then check each for auth middleware in the middleware chain. Flag routes handling sensitive operations without auth. |
| VC-025 (Weak Random) | `CallExpression` to `Math.random`, `random.random`, etc. where enclosing function name contains `token`, `key`, `secret`, `session`, `password`, `nonce`, `salt`, `hash`, `auth`, `csrf` |

### 5.5 Stage 3: Registry Check (`stages/registry-check.ts`)

Validates that imported/required packages actually exist in npm/PyPI. Catches hallucinated packages (VC-036).

```typescript
async function registryCheck(
  files: ScannableFile[],
  rules: Rule[]
): Promise<Finding[]> {
  const findings: Finding[] = [];

  // 1. Extract all dependencies from:
  //    - package.json "dependencies" and "devDependencies"
  //    - requirements.txt
  //    - import/require statements in source files
  const deps = extractAllDependencies(files);

  // 2. Deduplicate
  const uniqueDeps = [...new Set(deps.map(d => d.name))];

  // 3. Check each against registry (batched, with concurrency limit of 10)
  const results = await checkRegistries(uniqueDeps, { concurrency: 10 });

  // 4. Flag packages that:
  //    a) Don't exist at all (hallucinated) — CRITICAL
  //    b) Exist but have 0 weekly downloads and were created < 30 days ago — HIGH
  //    c) Are deprecated — MEDIUM
  //    d) Have known CVEs in the installed version — HIGH

  for (const result of results) {
    if (!result.exists) {
      findings.push(createHallucinatedPackageFinding(result));
    } else if (result.isSuspicious) {
      findings.push(createSuspiciousPackageFinding(result));
    }
  }

  return findings;
}

async function checkNpmPackage(name: string): Promise<RegistryResult> {
  try {
    const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
      headers: { "Accept": "application/json" },
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 404) return { name, exists: false };
    const data = await res.json();
    return {
      name,
      exists: true,
      deprecated: !!data.deprecated || !!data.versions?.[data["dist-tags"]?.latest]?.deprecated,
      weeklyDownloads: data.downloads,  // Needs separate API call to npm download counts
      createdAt: data.time?.created,
    };
  } catch {
    // Network error — don't flag, just skip
    return { name, exists: true, skipped: true };
  }
}

async function checkPypiPackage(name: string): Promise<RegistryResult> {
  try {
    const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`, {
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 404) return { name, exists: false };
    return { name, exists: true };
  } catch {
    return { name, exists: true, skipped: true };
  }
}
```

**Caching**: Registry results are cached in memory for the duration of the scan. For CI/CD, an optional `--cache-dir` flag writes results to disk so repeated scans don't re-check the same packages.

**Offline mode**: If `--offline` is passed, skip Stage 3 entirely. Also skip if all network requests fail (detect no internet and degrade gracefully).

### 5.6 Stage 4: Report Generation (`stages/report.ts`)

```typescript
function generateReport(
  findings: Finding[],
  config: ResolvedConfig
): ScanResult {
  // 1. Deduplicate (same file + line + rule = one finding)
  let deduped = deduplicateFindingsGlobal(findings);

  // 2. Apply severity context adjustments
  deduped = deduped.map(f => applySeverityContext(f));

  // 3. Filter by minimum severity
  const filtered = deduped.filter(
    f => severityOrder[f.severity] >= severityOrder[config.severity]
  );

  // 4. Filter out ignored rules
  const afterIgnore = filtered.filter(
    f => !config.ignore.includes(f.ruleId)
  );

  // 5. Detect pattern chains
  const chains = detectChains(afterIgnore);

  // 6. Sort: critical first, then by file path
  const sorted = sortFindings(afterIgnore);

  // 7. Build summary
  return {
    findings: sorted,
    chains,
    summary: buildSummary(sorted),
    metadata: { version: VERSION, timestamp: new Date().toISOString(), config },
  };
}
```

---

## 6. Rule Implementation Examples

### 6.1 VC-001: SQL Injection (Regex + AST)

```typescript
// src/rules/injection/sql-injection.ts

import type { Rule, RegexPattern, Finding } from "../types";

const SQL_KEYWORDS = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION)\b/i;

export const sqlInjectionRule: Rule = {
  id: "VC-001",
  name: "SQL Injection via String Interpolation",
  category: "injection",
  severity: "critical",
  cwe: ["CWE-89"],
  cvss: 8.8,
  languages: ["python", "javascript", "typescript"],
  description: "SQL query constructed using string interpolation with user-controlled input instead of parameterized queries.",
  whyAiProducesThis: "AI models are trained on millions of code examples that use string concatenation for SQL queries. This pattern appears thousands of times in tutorials and Stack Overflow answers. LLMs reproduce it because it's the statistically most common pattern in training data. Research shows AI-assisted developers produce SQL injection at 5.1x the rate of unassisted developers (Perry et al. 2023).",
  fixSuggestion: "Use parameterized queries with placeholder values. Never interpolate user input into SQL strings.",
  autoFixable: false,  // Too context-dependent for safe auto-fix
  relatedPatterns: ["VC-020", "VC-040"],  // Often appears with missing auth and verbose errors

  regexPatterns: [
    // Python: f-string in execute
    { pattern: /\.execute\(\s*f["']/,           language: "python",     confidence: "high",   extractLine: true },
    // Python: % formatting in execute  
    { pattern: /\.execute\(\s*["'].*["']\s*%/,  language: "python",     confidence: "high",   extractLine: true },
    // Python: .format() in execute
    { pattern: /\.execute\(\s*["'].*\.format\(/, language: "python",     confidence: "high",   extractLine: true },
    // JS: template literal in query
    { pattern: /\.query\(\s*`[^`]*\$\{/,        language: "javascript", confidence: "high",   extractLine: true },
    // JS: string concat in query
    { pattern: /\.query\(\s*["'].*\+/,           language: "javascript", confidence: "medium", extractLine: true },
  ],

  astVisitor(tree, filePath, source) {
    const findings: Finding[] = [];
    // Walk tree looking for call expressions where:
    // 1. Callee matches DB execution methods
    // 2. First argument is a template literal or binary expression (string concat)
    // 3. Template literal contains expression(s) OR concat includes identifier
    // 4. The SQL_KEYWORDS regex matches the string content
    
    // Implementation uses tree-sitter cursor to walk nodes
    // ... (tree-sitter visitor logic)
    
    return findings;
  },

  shouldSkip(context) {
    return context.isTestFile || context.isExampleFile;
  },
};
```

### 6.2 VC-018: Hardcoded Credentials (Regex + Entropy)

```typescript
// src/rules/auth/hardcoded-creds.ts

import { calculateEntropy } from "../../utils/entropy";

// Known API key prefixes
const API_KEY_PREFIXES = [
  /sk-[a-zA-Z0-9]{20,}/,                    // OpenAI
  /sk-proj-[a-zA-Z0-9]{20,}/,               // OpenAI project
  /sk-ant-[a-zA-Z0-9]{20,}/,                // Anthropic
  /AKIA[0-9A-Z]{16}/,                        // AWS Access Key
  /ghp_[a-zA-Z0-9]{36}/,                     // GitHub Personal Access Token
  /glpat-[a-zA-Z0-9\-_]{20,}/,              // GitLab
  /xoxb-[0-9]+-[a-zA-Z0-9]+/,              // Slack Bot Token
  /xoxp-[0-9]+-[a-zA-Z0-9]+/,              // Slack User Token
  /SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}/, // SendGrid
  /sk_live_[a-zA-Z0-9]{24,}/,               // Stripe
  /pk_live_[a-zA-Z0-9]{24,}/,               // Stripe publishable (less severe)
];

// Variable names that suggest secrets
const SECRET_VAR_NAMES = /\b(api[_-]?key|secret[_-]?key|auth[_-]?token|password|passwd|pwd|jwt[_-]?secret|private[_-]?key|access[_-]?token|client[_-]?secret|database[_-]?url|db[_-]?password|encryption[_-]?key)\b/i;

export const hardcodedCredsRule: Rule = {
  id: "VC-018",
  name: "Hardcoded Credentials",
  category: "auth",
  severity: "critical",
  cwe: ["CWE-798", "CWE-259"],
  cvss: 9.1,
  languages: ["python", "javascript", "typescript"],
  // ... other metadata

  regexPatterns: [
    // Known API key patterns
    ...API_KEY_PREFIXES.map(pattern => ({
      pattern,
      language: "all" as const,
      confidence: "high" as const,
      extractLine: true,
    })),
  ],

  astVisitor(tree, filePath, source) {
    const findings: Finding[] = [];
    
    // Walk AST looking for:
    // 1. Variable assignments where LHS name matches SECRET_VAR_NAMES
    //    and RHS is a string literal with entropy > 3.5
    // 2. Object properties with secret-like keys and string literal values
    // 3. Function calls to auth/crypto libraries with inline string arguments
    //    e.g., jwt.sign(payload, "hardcoded-secret")
    
    // Entropy check prevents flagging:
    //   SECRET_KEY = "placeholder"  (low entropy, probably placeholder)
    //   SECRET_KEY = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"  (high entropy, real secret)
    
    return findings;
  },

  shouldSkip(context) {
    // Don't flag in .env.example, test files, or fixture files
    if (context.isTestFile || context.isExampleFile) return true;
    if (context.filePath.endsWith(".example")) return true;
    if (context.filePath.includes("fixture")) return true;
    return false;
  },
};
```

### 6.3 VC-036: Hallucinated Packages (Registry Check)

```typescript
// src/rules/supply-chain/hallucinated-pkg.ts

export const hallucinatedPackageRule: Rule = {
  id: "VC-036",
  name: "Hallucinated Package Name (Slopsquatting Risk)",
  category: "supply-chain",
  severity: "critical",
  cwe: ["CWE-829"],
  cvss: 9.3,
  languages: ["python", "javascript", "typescript"],
  description: "A dependency references a package that does not exist in the official registry. This may be an AI hallucination — a package name the model invented. Attackers register these names with malicious code (slopsquatting).",
  whyAiProducesThis: "LLMs hallucinate plausible package names by blending real package names. Research shows ~20% of AI-recommended packages don't exist, and 43% of hallucinated names are repeatable across prompts, making them reliable attack targets. The PhantomRaven campaign (2025-2026) exploited exactly this pattern with 88 malicious npm packages.",
  fixSuggestion: "Verify this package exists. If it doesn't, find the correct package name. If you're unsure, search npm/PyPI directly.",
  autoFixable: false,
  relatedPatterns: ["VC-037", "VC-060"],

  async registryCheck(dependencies) {
    const findings: Finding[] = [];

    for (const dep of dependencies) {
      const result = dep.ecosystem === "npm"
        ? await checkNpmPackage(dep.name)
        : await checkPypiPackage(dep.name);

      if (!result.exists) {
        findings.push({
          ruleId: "VC-036",
          ruleName: this.name,
          category: this.category,
          file: dep.sourceFile,       // package.json or requirements.txt
          line: dep.sourceLine,
          column: 0,
          severity: "critical",
          baseSeverity: "critical",
          cvss: 9.3,
          cwe: ["CWE-829"],
          description: `Package "${dep.name}" does not exist in ${dep.ecosystem}. This may be a hallucinated package name.`,
          whyAiProducesThis: this.whyAiProducesThis,
          fixSuggestion: this.fixSuggestion,
          codeSnippet: `"${dep.name}": "${dep.version || "*"}"`,
          language: dep.ecosystem === "npm" ? "javascript" : "python",
          detectionStage: "registry",
          confidence: "high",
          autoFixable: false,
          relatedPatterns: this.relatedPatterns,
        });
      }
    }

    return findings;
  },
};
```

---

## 7. Severity Scoring Implementation

```typescript
// src/scoring/severity.ts

interface SeverityContext {
  isInAuthFunction: boolean;
  isInPaymentFunction: boolean;
  isInAdminRoute: boolean;
  isInTestFile: boolean;
  isReadOnlyOperation: boolean;
  hasAuthMiddleware: boolean;
  functionName: string;
}

const AUTH_INDICATORS = /\b(auth|login|signup|register|password|credential|token|session|jwt|oauth|verify|authenticate)\b/i;
const PAYMENT_INDICATORS = /\b(pay|charge|bill|invoice|stripe|checkout|purchase|order|transfer|transaction|refund)\b/i;
const ADMIN_INDICATORS = /\b(admin|superuser|root|manage|dashboard|internal)\b/i;

function extractContext(finding: Finding, fileContent: string): SeverityContext {
  // Analyze the surrounding function/class to determine context
  const enclosingFunction = findEnclosingFunction(finding.line, fileContent);
  const functionName = enclosingFunction?.name || "";

  return {
    isInAuthFunction: AUTH_INDICATORS.test(functionName),
    isInPaymentFunction: PAYMENT_INDICATORS.test(functionName),
    isInAdminRoute: ADMIN_INDICATORS.test(functionName),
    isInTestFile: finding.file.match(/\b(test|spec|__tests__)\b/) !== null,
    isReadOnlyOperation: /\b(get|read|fetch|list|show|display|view)\b/i.test(functionName),
    hasAuthMiddleware: false,  // Determined by VC-020 rule
    functionName,
  };
}

function applySeverityContext(finding: Finding): Finding {
  const severityValues = { critical: 10, high: 8, medium: 5, low: 2 };
  let score = severityValues[finding.baseSeverity];

  const ctx = extractContext(finding, "");  // File content passed in real implementation

  if (ctx.isInAuthFunction) score *= 1.5;
  if (ctx.isInPaymentFunction) score *= 1.5;
  if (ctx.isInAdminRoute) score *= 1.3;
  if (ctx.isInTestFile) score *= 0.3;
  if (ctx.isReadOnlyOperation) score *= 0.7;

  score = Math.min(score, 10);

  const newSeverity: Severity =
    score >= 9 ? "critical" :
    score >= 7 ? "high" :
    score >= 4 ? "medium" : "low";

  return { ...finding, severity: newSeverity, cvss: Math.round(score * 10) / 10 };
}
```

---

## 8. Terminal Formatter Specification

### 8.1 Colors

```
CRITICAL:  Red background, white text, bold      (chalk.bgRed.white.bold)
HIGH:      Red text, bold                         (chalk.red.bold)
MEDIUM:    Yellow text                            (chalk.yellow)
LOW:       Gray text                              (chalk.gray)
File path: Cyan                                   (chalk.cyan)
Line num:  Dim                                    (chalk.dim)
Rule ID:   Dim                                    (chalk.dim)
Fix:       Green                                  (chalk.green)
Separator: Dim horizontal line                    (chalk.dim("─".repeat(50)))
```

### 8.2 Layout Per Finding

```
  ✗ CRITICAL  src/api/users.py:23                              (VC-001)
    SQL Injection via String Interpolation
    Query uses f-string with user input instead of parameterized query.
    
    22 │ def get_user(username):
    23 │     query = f"SELECT * FROM users WHERE name = '{username}'"
    24 │     cursor.execute(query)

    Fix: Use parameterized query — cursor.execute("...WHERE name = %s", (username,))
```

### 8.3 Summary Footer

```
  ─────────────────────────────────────────────────
  vibecheck v1.0.0 · Scanned 47 files in 1.2s
  
  12 findings: 4 critical · 5 high · 3 medium
  
  1 pattern chain detected:
    ⚡ "Unauthenticated Data Breach" — VC-020 + VC-001 in src/api/
  ─────────────────────────────────────────────────
```

### 8.4 Zero Findings

```
  ─────────────────────────────────────────────────
  vibecheck v1.0.0 · Scanned 47 files in 0.8s
  
  ✓ No issues found. Your vibe is clean.
  ─────────────────────────────────────────────────
```

---

## 9. Entropy Calculation for Secret Detection

```typescript
// src/utils/entropy.ts

export function shannonEntropy(str: string): number {
  if (str.length === 0) return 0;

  const freq = new Map<string, number>();
  for (const char of str) {
    freq.set(char, (freq.get(char) || 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    if (p > 0) entropy -= p * Math.log2(p);
  }

  return entropy;
}

// Thresholds determined empirically:
// "placeholder"           → ~3.0  (low — skip)
// "my-secret"             → ~2.9  (low — skip)
// "a1b2c3d4e5f6"          → ~3.6  (borderline)
// "sk-proj-abc123def456"  → ~3.8  (flag)
// Real API keys           → ~4.0+ (definitely flag)
export const ENTROPY_THRESHOLD = 3.5;
```

---

## 10. Build & Distribution

### 10.1 Build

```bash
# tsup.config.ts
export default defineConfig({
  entry: ["src/cli.ts"],
  format: ["cjs"],           # CJS for maximum Node.js compatibility
  target: "node20",
  dts: true,                 # Generate .d.ts for library usage
  clean: true,
  banner: {
    js: "#!/usr/bin/env node", # Make it executable
  },
});
```

### 10.2 package.json

```json
{
  "name": "vibecheck",
  "version": "1.0.0",
  "description": "Security scanner for AI-generated code",
  "bin": {
    "vibecheck": "./dist/cli.js"
  },
  "files": ["dist"],
  "engines": { "node": ">=20" },
  "keywords": ["security", "ai", "vibe-coding", "scanner", "vulnerability"],
  "license": "MIT"
}
```

### 10.3 Usage

```bash
# npx (zero install)
npx vibecheck

# Global install
npm install -g vibecheck
vibecheck

# CI/CD
npx vibecheck --ci --severity critical --json > vibecheck-report.json
```

---

## 11. Testing Strategy

### 11.1 Test Structure

```
test/
├── fixtures/              # Real vulnerable and safe code samples
│   ├── python/
│   │   ├── sql-injection/
│   │   │   ├── MANIFEST.json          # Lists expected findings for each file
│   │   │   ├── vulnerable-fstring.py
│   │   │   ├── vulnerable-concat.py
│   │   │   ├── vulnerable-orderby-almost-right.py
│   │   │   ├── safe-parameterized.py
│   │   │   └── safe-orm-filter.py
│   │   └── ...
│   └── javascript/
│       └── ...
├── rules/                 # Unit tests — one file per rule
│   ├── sql-injection.test.ts
│   └── ...
├── stages/                # Stage integration tests
│   ├── fast-pass.test.ts
│   ├── ast-pass.test.ts
│   └── registry-check.test.ts
├── scoring/
│   ├── severity.test.ts
│   └── chains.test.ts
├── scanner.test.ts        # Full pipeline end-to-end
└── cli.test.ts            # CLI arg parsing, exit codes, output format
```

### 11.2 Fixture MANIFEST.json

Each fixture directory has a manifest declaring expected findings:

```json
{
  "vulnerable-fstring.py": {
    "shouldFind": ["VC-001"],
    "line": 3,
    "severity": "critical"
  },
  "safe-parameterized.py": {
    "shouldFind": [],
    "note": "Correct parameterized query — must NOT flag"
  },
  "vulnerable-orderby-almost-right.py": {
    "shouldFind": ["VC-001"],
    "line": 8,
    "severity": "critical",
    "note": "Parameters used for WHERE clause but ORDER BY is interpolated"
  }
}
```

Tests automatically load the manifest and verify each fixture produces exactly the expected findings — no more, no less.

### 11.3 Accuracy Metrics

Run the full test suite against fixtures and report:
- **True positive rate** (recall): Findings correctly identified / total known vulnerabilities
- **False positive rate**: Incorrect findings / total findings
- **Target**: ≥ 85% recall, ≤ 10% false positive rate

---

## 12. Implementation Order

Build in this exact order. Each phase produces a working artifact.

### Phase A: Scaffolding (Day 1-2)
1. `npm init`, tsconfig, tsup, vitest
2. CLI entry point with commander — `vibecheck --help` works
3. File discovery with fast-glob
4. Scanner skeleton that discovers files and prints count
5. **Milestone**: `npx vibecheck .` runs and outputs "Scanned N files"

### Phase B: Fast Pass + First 3 Rules (Day 3-5)
1. Fast-pass stage with regex engine
2. Terminal formatter (basic version)
3. Implement VC-018 (hardcoded creds) — highest confidence regex rule
4. Implement VC-048 (permissive CORS) — simple regex rule
5. Implement VC-025 (weak random) — regex + variable name context
6. Test fixtures for all 3 rules
7. **Milestone**: `npx vibecheck .` finds real issues and prints beautiful output

### Phase C: AST Pass + Next 3 Rules (Day 6-10)
1. Tree-sitter WASM setup (or Babel fallback)
2. AST pass stage
3. Implement VC-001/002/003 (SQL injection) — regex + AST
4. Implement VC-012/015 (XSS) — AST for dangerouslySetInnerHTML + innerHTML
5. Implement VC-020 (missing auth on routes) — AST semantic analysis
6. Test fixtures for all rules
7. **Milestone**: Scanner detects structural patterns, not just text patterns

### Phase D: Registry Check + Final Rule (Day 11-13)
1. Registry check stage (npm + PyPI API)
2. Implement VC-036 (hallucinated packages)
3. Dependency extraction from package.json / requirements.txt
4. Caching and offline fallback
5. **Milestone**: All 8 v1 rules working

### Phase E: Scoring, Chains, Polish (Day 14-17)
1. Severity context scoring
2. Pattern chain detection
3. JSON output formatter
4. `.vibecheckrc` config loading
5. `--ci` mode with exit codes
6. `--ignore` flag
7. `--severity` threshold
8. **Milestone**: All CLI flags working, output is polished

### Phase F: Testing, GitHub Action, README (Day 18-21)
1. Complete test fixture corpus (minimum 50 files)
2. All rule unit tests passing
3. End-to-end scanner tests
4. CLI integration tests
5. GitHub Action wrapper
6. README with installation, usage, rule reference
7. **Milestone**: Ready to ship

---

*This document, combined with the Pattern Database and PRD, contains everything needed to build VibeCheck v1. Feed all three documents to your AI coding agent as context.*
