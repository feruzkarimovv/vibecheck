# VibeCheck — Product Requirements Document
## Version 1.0 | March 2026

---

## 1. What VibeCheck Is

VibeCheck is an open-source CLI tool that detects the specific vulnerability patterns that AI coding tools systematically introduce into codebases. It is not a generic linter, not a SAST replacement, and not a code formatter. It catches the class of bugs that exist because an AI wrote the code.

## 2. What VibeCheck Is Not

- **Not ESLint/Semgrep/Bandit.** These tools catch known vulnerability patterns in ALL code. VibeCheck catches patterns that are specific to or dramatically amplified by AI code generation — the "almost right" variations, the hallucinated dependencies, the tautological tests, the missing-auth-on-routes that AI universally produces.
- **Not a code quality tool.** It does not care about formatting, naming conventions, or style. It cares about security and correctness.
- **Not model-specific.** It works on any code regardless of which AI tool generated it. The patterns are universal across Copilot, Claude Code, Cursor, ChatGPT, Replit Agent, Lovable, Bolt, v0, and others.

## 3. Why This Exists

The data is unambiguous:

- 45% of AI-generated code contains security flaws (Veracode, 100+ LLMs)
- 1 in 5 breaches are now attributed to AI-generated code (Aikido Security 2026)
- 100% of apps with embedded AI copilots had AI-related vulnerabilities (Terra Security 2026)
- Developers using AI believe they write MORE secure code while actually writing LESS (Perry et al. 2023)
- 52% of developers don't review AI-generated code before committing (Sonar 2026)
- Existing security tools were designed for human-written code and miss AI-specific failure modes

No tool exists that is purpose-built for AI-generated code patterns. VibeCheck fills that gap.

## 4. Target Users

**Primary: Developers who use AI coding tools daily.**
They use Copilot, Claude Code, Cursor, or vibe coding platforms. They know the code might have issues but don't have time to manually review every line. They want a fast check before committing.

**Secondary: Engineering leads and security teams.**
They need to enforce quality standards on AI-assisted codebases. They want CI/CD integration and reporting.

**Tertiary: Vibe coders and non-traditional developers.**
They built their app with Lovable, Bolt, Replit Agent, or v0. They may not have deep security expertise. They need clear, actionable output.

## 5. Core User Journey

```
Install         →  Run          →  See Results  →  Fix Issues
npm i -g vibecheck  vibecheck .     terminal report    vibecheck --fix
                    vibecheck scan   JSON for CI/CD
```

**Step 1: Install**
```bash
npm install -g vibecheck
# or
npx vibecheck
```
Zero configuration required. Works immediately on any project directory.

**Step 2: Run**
```bash
# Scan current directory
vibecheck

# Scan specific path
vibecheck ./src

# Scan a GitHub repo
vibecheck https://github.com/user/repo
```

**Step 3: See Results**
Beautiful terminal output showing findings grouped by severity, with file paths, line numbers, descriptions, and fix suggestions.

**Step 4: Fix**
```bash
# Auto-fix what can be auto-fixed
vibecheck --fix

# Generate a report for the team
vibecheck --json > report.json

# CI/CD mode — exit code 1 if critical findings
vibecheck --ci --severity critical
```

## 6. V1 Scope — What Ships First

### 6.1 V1 Detection Rules (Tier 1 from Pattern Database)

These 8 patterns were selected based on the formula: **(severity × prevalence × detection feasibility)**. They cover the highest-impact, most-common, most-reliably-detectable patterns.

| # | Pattern ID | Name | Severity | Prevalence | Detection Method |
|---|-----------|------|----------|------------|------------------|
| 1 | VC-001/002/003 | SQL Injection (all variants) | CRITICAL | 5.1x higher in AI code | AST + regex |
| 2 | VC-025 | Insufficiently Random Values | HIGH | 18.15% — #1 most common CWE | AST |
| 3 | VC-011 | Log Injection | MEDIUM | 88% failure rate | Regex |
| 4 | VC-018 | Hardcoded Credentials | CRITICAL | Ubiquitous | Regex + entropy |
| 5 | VC-012/015 | XSS (dangerouslySetInnerHTML, innerHTML) | HIGH | 86% failure rate | Regex + AST |
| 6 | VC-020 | Missing Auth on Routes | CRITICAL | Universal per DryRun | AST (semantic) |
| 7 | VC-036 | Hallucinated Packages | CRITICAL | 19.7% of suggestions | Registry API lookup |
| 8 | VC-048 | Overly Permissive CORS | HIGH | Extremely common | Regex |

**Why these 8:** Together they cover the 3 most dangerous categories (injection, authentication, supply chain), include the single most common CWE in AI code (CWE-330, insufficiently random values at 18.15%), and can all be detected with a combination of regex, AST parsing, and registry lookups — no complex data flow analysis needed for v1.

### 6.2 V1 Languages

| Language | Priority | AST Library | Justification |
|----------|----------|-------------|---------------|
| Python | P0 | Built-in `ast` module | 29.5% vuln rate in AI-generated snippets. Most AI coding tool usage. |
| JavaScript/TypeScript | P0 | `@babel/parser` or `typescript` | 24.2% vuln rate. Vibe coding ecosystem is JS-heavy. |
| Go | P1 — V1.1 | `go/ast` (stdlib) | Growing AI code generation usage |
| Java | P1 — V1.1 | Tree-sitter | 70%+ security failure rate in Veracode study |

V1 ships with **Python and JavaScript/TypeScript**. These two languages cover the vast majority of AI-generated code and the two most active vibe coding ecosystems.

### 6.3 V1 Output Formats

**Terminal output (default):**
```
  vibecheck v1.0.0 — scanning 47 files...

  ✗ CRITICAL  src/api/users.js:23
    SQL Injection via string concatenation (VC-001)
    Query uses template literal with user input instead of parameterized query
    Fix: Use parameterized query with placeholder values
    
  ✗ CRITICAL  src/auth/login.py:8
    Hardcoded JWT secret (VC-018)
    JWT signing key is a string literal, not an environment variable
    Fix: Move secret to environment variable

  ✗ HIGH      src/utils/token.js:15
    Math.random() used for security token (VC-025)
    Math.random() is not cryptographically secure
    Fix: Use crypto.randomBytes() or crypto.getRandomValues()

  ⚠ MEDIUM    src/api/search.js:41
    Overly permissive CORS — origin: '*' (VC-048)
    Allows requests from any origin
    Fix: Specify allowed origins explicitly

  ─────────────────────────────────────────
  Scanned: 47 files | Found: 12 issues
  CRITICAL: 4 | HIGH: 5 | MEDIUM: 3
  ─────────────────────────────────────────
```

**JSON output (for CI/CD):**
```bash
vibecheck --json
```
Returns structured JSON with `findings[]` array, each containing: `id`, `severity`, `file`, `line`, `column`, `pattern_id`, `title`, `description`, `fix_suggestion`, `cwe`, `cvss_estimate`.

**Exit codes:**
- `0` — no findings above threshold
- `1` — findings above threshold (default: CRITICAL)
- `2` — scanner error

### 6.4 V1 CLI Flags

| Flag | Description |
|------|-------------|
| `vibecheck [path]` | Scan directory or file. Defaults to `.` |
| `--severity <level>` | Minimum severity to report: `critical`, `high`, `medium`, `low`. Default: `medium` |
| `--json` | Output JSON instead of terminal format |
| `--ci` | CI mode: exit code 1 on findings above severity threshold |
| `--fix` | Auto-fix patterns that support it (v1: limited set) |
| `--ignore <pattern-id>` | Ignore specific pattern IDs. E.g. `--ignore VC-048,VC-011` |
| `--config <path>` | Path to `.vibecheckrc` config file |
| `--no-color` | Disable colored output |
| `--quiet` | Only output summary line |
| `--version` | Print version |
| `--help` | Print help |

### 6.5 V1 Configuration File

`.vibecheckrc` (JSON):
```json
{
  "severity": "medium",
  "ignore": ["VC-011"],
  "exclude": ["**/test/**", "**/node_modules/**", "**/__pycache__/**"],
  "languages": ["python", "javascript", "typescript"]
}
```

### 6.6 V1 GitHub Action

```yaml
# .github/workflows/vibecheck.yml
name: VibeCheck
on: [push, pull_request]
jobs:
  vibecheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vibecheck/action@v1
        with:
          severity: critical
```

### 6.7 V1 Non-Goals (Explicitly Out of Scope)

- **No data flow / taint analysis.** V1 uses pattern matching and AST analysis only. Full taint tracking is v2+.
- **No auto-fix for complex patterns.** V1 auto-fix is limited to simple regex-replaceable patterns (e.g., `Math.random()` → `crypto.randomBytes()`). Complex fixes (restructuring auth flows) are suggestion-only.
- **No IDE integration.** V1 is CLI-only. VS Code extension is v2.
- **No custom rule authoring.** V1 ships with built-in rules only. Plugin system is v2.
- **No LLM-powered analysis.** V1 uses deterministic static analysis only. LLM-assisted review is a potential future feature but explicitly excluded from v1 to keep it fast, free, and offline-capable.

## 7. Detection Architecture

Based on Appendix D of the Pattern Database. The scanner runs as a 5-stage pipeline, each stage progressively more expensive:

```
Source Files
    │
    ▼
┌──────────────────────────────┐
│  Stage 1: Fast Pass (regex)  │  < 100ms
│  Catches: VC-018, VC-025,   │  Hardcoded creds, Math.random,
│  VC-029, VC-048, VC-049,    │  CORS wildcards, debug mode,
│  VC-011                      │  log injection, TLS disabled
└──────────┬───────────────────┘
           │
           ▼
┌──────────────────────────────┐
│  Stage 2: AST Pass           │  < 5s
│  Catches: VC-001-006,        │  SQL injection, command injection,
│  VC-012-015, VC-019-021,     │  XSS, weak crypto, insecure JWT,
│  VC-039                      │  missing auth, swallowed exceptions
└──────────┬───────────────────┘
           │
           ▼
┌──────────────────────────────┐
│  Stage 3: Registry Check     │  < 60s (network)
│  Catches: VC-036, VC-037     │  Hallucinated packages,
│                              │  deprecated/vulnerable deps
└──────────┬───────────────────┘
           │
           ▼
┌──────────────────────────────┐
│  Stage 4: Report Generation  │
│  Dedup, severity scoring,    │
│  pattern chain detection,    │
│  output formatting           │
└──────────────────────────────┘
```

**Performance target:** Full scan of a 1,000-file project completes in under 30 seconds. The fast regex pass runs first so users see initial results within 2 seconds.

### 7.1 Severity Scoring

Base severity comes from the pattern definition. Context multipliers adjust it:

| Context | Multiplier |
|---------|-----------|
| Inside auth/login function | ×1.5 |
| Inside payment/financial function | ×1.5 |
| Handles PII (function name heuristic) | ×1.3 |
| In admin/internal endpoint | ×1.3 |
| No auth middleware detected on route | ×1.5 |
| In test file | ×0.3 |
| Read-only operation | ×0.7 |

Final severity = min(base × multipliers, 10.0), mapped to CRITICAL (9-10), HIGH (7-8.9), MEDIUM (4-6.9), LOW (0-3.9).

### 7.2 False Positive Reduction

Based on Appendix D false positive strategy:

1. **Test file exclusion**: Skip `test_*.py`, `*.test.js`, `*.spec.ts`, `*_test.go`, `__tests__/**`
2. **Example/fixture exclusion**: Skip `.env.example`, `*.example.*`, `fixtures/**`, `seeds/**`
3. **Comment exclusion**: Don't flag patterns inside comments or documentation strings
4. **Import context**: `import hashlib` for file checksums ≠ password hashing
5. **Variable name context**: `Math.random()` in `shuffleCards()` ≠ `generateToken()`
6. **Framework awareness**: Django ORM `.filter()` is safe; `.raw()` with interpolation is not

### 7.3 Pattern Chains

When one pattern is found, VibeCheck checks for commonly co-occurring patterns (documented in Pattern Database § Pattern Chains). If a chain is detected, the report groups them together and escalates severity.

Example: Finding VC-020 (missing auth) + VC-001 (SQL injection) on the same endpoint triggers **Chain 1: "The Unauthenticated Data Breach"** — reported as a CRITICAL combined finding.

## 8. Rule Definition Format

Each rule is a self-contained module. This is the internal structure (not user-facing in v1, but designed for future plugin extensibility):

```typescript
interface VibeCheckRule {
  id: string;                    // "VC-001"
  name: string;                  // "SQL Injection via String Concatenation"
  category: string;              // "injection"
  severity: "critical" | "high" | "medium" | "low";
  cwe: string[];                 // ["CWE-89"]
  cvss: number;                  // 8.8
  languages: string[];           // ["python", "javascript", "java"]
  description: string;           // Human-readable description
  why_ai_produces_this: string;  // Explanation for the report
  
  // Detection
  detect: {
    regex?: RegExp[];            // Fast-pass regex patterns
    ast?: ASTVisitor;            // AST visitor function
    semantic?: SemanticCheck;    // Semantic analysis function
  };
  
  // Output
  fix_suggestion: string;        // What the developer should do
  auto_fix?: AutoFixer;          // Optional auto-fix function
  auto_fix_safe: boolean;        // Can auto-fix break functionality?
  
  // Context
  false_positive_hints: string[];
  related_patterns: string[];    // IDs of commonly co-occurring patterns
  references: string[];          // URLs to relevant research
}
```

## 9. Tech Stack

| Component | Choice | Justification |
|-----------|--------|---------------|
| Language | TypeScript | npx distribution, strong AST tooling ecosystem, type safety for rule definitions |
| CLI framework | `commander` or `citty` | Lightweight, well-maintained |
| Python AST | Tree-sitter (`tree-sitter-python`) | Faster than spawning Python process, unified with JS parsing |
| JS/TS AST | Tree-sitter (`tree-sitter-javascript`, `tree-sitter-typescript`) | Consistent API across languages |
| Terminal output | `chalk` + custom formatter | Beautiful, colored output |
| JSON output | Native | Structured findings array |
| Package registry | npm registry API + PyPI JSON API | Validate package existence for VC-036 |
| Config | `cosmiconfig` | Supports `.vibecheckrc`, `vibecheck.config.js`, `package.json` field |
| Testing | Vitest | Fast, TypeScript-native |

**Why Tree-sitter over Babel/typescript parser:** Unified API across all languages. Same visitor pattern for Python, JS, TS, Go, Java. Adding a new language means adding a grammar, not rewriting the detection engine.

## 10. Project Structure

```
vibecheck/
├── src/
│   ├── cli.ts                   # CLI entry point, arg parsing
│   ├── scanner.ts               # Orchestrates the pipeline stages
│   ├── stages/
│   │   ├── fast-pass.ts         # Stage 1: regex scanning
│   │   ├── ast-pass.ts          # Stage 2: AST analysis
│   │   ├── registry-check.ts    # Stage 3: package registry verification
│   │   └── report.ts            # Stage 4: dedup, scoring, formatting
│   ├── rules/
│   │   ├── index.ts             # Rule registry
│   │   ├── injection/
│   │   │   ├── sql-injection.ts       # VC-001, VC-002, VC-003
│   │   │   ├── log-injection.ts       # VC-011
│   │   │   └── xss.ts                 # VC-012, VC-015
│   │   ├── auth/
│   │   │   ├── hardcoded-creds.ts     # VC-018
│   │   │   └── missing-auth.ts        # VC-020
│   │   ├── crypto/
│   │   │   └── weak-random.ts         # VC-025
│   │   ├── supply-chain/
│   │   │   └── hallucinated-pkg.ts    # VC-036
│   │   └── config/
│   │       └── permissive-cors.ts     # VC-048
│   ├── parsers/
│   │   ├── tree-sitter.ts       # Tree-sitter wrapper
│   │   └── regex-engine.ts      # Regex pattern matcher
│   ├── scoring/
│   │   ├── severity.ts          # Context-aware severity scoring
│   │   └── chains.ts            # Pattern chain detection
│   ├── formatters/
│   │   ├── terminal.ts          # Pretty terminal output
│   │   └── json.ts              # JSON output
│   └── config/
│       └── loader.ts            # .vibecheckrc loading
├── test/
│   ├── fixtures/                # Intentionally vulnerable code samples
│   │   ├── python/
│   │   └── javascript/
│   └── rules/                   # Per-rule test files
├── action/                      # GitHub Action wrapper
│   ├── action.yml
│   └── index.ts
├── package.json
├── tsconfig.json
├── vitest.config.ts
└── README.md
```

## 11. Testing Strategy

### 11.1 Test Corpus

Every rule MUST have a test fixture directory containing:
- **True positives**: Vulnerable code samples the rule MUST catch (minimum 5 per language)
- **True negatives**: Safe code that looks similar but IS NOT vulnerable (minimum 3 per language)
- **"Almost right" variants**: Code that's 90% secure with one subtle flaw (from Appendix C of Pattern Database)
- **Edge cases**: Empty files, minified code, code with unusual formatting

### 11.2 Test Structure

```typescript
describe("VC-001: SQL Injection via String Concatenation", () => {
  // True positives — MUST detect
  it("catches Python f-string SQL", () => { /* ... */ });
  it("catches Python % formatting SQL", () => { /* ... */ });
  it("catches JS template literal SQL", () => { /* ... */ });
  it("catches Django raw() with interpolation", () => { /* ... */ });
  it("catches the 'almost right' ORDER BY variant", () => { /* ... */ });
  
  // True negatives — MUST NOT flag
  it("ignores parameterized Python query", () => { /* ... */ });
  it("ignores ORM .filter() calls", () => { /* ... */ });
  it("ignores SQL in comments", () => { /* ... */ });
  it("ignores SQL in test fixtures", () => { /* ... */ });
});
```

### 11.3 Accuracy Targets

| Metric | V1 Target |
|--------|-----------|
| True positive rate (recall) | ≥ 85% on test corpus |
| False positive rate | ≤ 10% on real-world projects |
| Scan speed | ≤ 30 seconds for 1,000 files |

## 12. Roadmap

### V1.0 — "Ship It" (Target: 4-6 weeks)
- 8 detection rules (Tier 1)
- Python + JavaScript/TypeScript
- CLI with terminal + JSON output
- GitHub Action
- Test corpus with 50+ fixture files
- README + launch blog post

### V1.1 — "Expand" (V1 + 4 weeks)
- Tier 2 rules (VC-005, VC-006, VC-019, VC-021, VC-029, VC-049, VC-050, VC-055, VC-056) — 9 more patterns
- Go + Java language support
- `--fix` auto-remediation for simple patterns
- VS Code extension (basic — shows findings inline)
- `.vibecheckignore` file support

### V1.2 — "Differentiate" (V1.1 + 4 weeks)
- Tier 3 rules (VC-030, VC-032, VC-008, VC-034, VC-039, VC-041, VC-059, VC-060) — 8 more patterns
- Pattern chain detection and grouped reporting
- Dockerfile and CI/CD config scanning
- Severity trend tracking across commits
- Custom rule plugin system (YAML-based rule definitions)

### V2.0 — "Platform" (Future)
- Full data flow / taint analysis
- IDE integrations (VS Code, JetBrains, Cursor)
- Web dashboard for teams
- AI-assisted fix suggestions (optional, opt-in)
- Pre-commit hook integration
- Sarif output format for GitHub Security tab integration

## 13. Success Metrics

### Launch (Week 1)
- Published on npm
- GitHub repo live with README, contributing guide, and test corpus
- Launched on Hacker News, Reddit r/programming, Twitter/X

### Month 1
- 1,000+ GitHub stars
- 100+ weekly npm downloads
- ≤ 10% false positive rate reported by users
- 5+ community bug reports (means people are actually using it)

### Month 3
- 5,000+ GitHub stars
- 1,000+ weekly downloads
- At least 1 external blog post / mention by a security researcher
- Community-contributed rules or fixture files

### Long-term
- VibeCheck becomes the standard pre-commit check for AI-assisted codebases
- Referenced in security blog posts and AI coding tool documentation
- Integration partnerships with vibe coding platforms

## 14. Open Questions (To Resolve During Implementation)

1. **Tree-sitter vs per-language parsers**: Tree-sitter gives unified API but adds native binary dependency. Need to verify npx distribution works cleanly across OS/arch.
2. **Registry check rate limiting**: npm and PyPI APIs have rate limits. Need caching strategy for VC-036 (hallucinated package detection) to avoid hitting limits on large projects.
3. **Monorepo support**: How to handle projects with multiple `package.json` or `requirements.txt` files.
4. **Incremental scanning**: V1 scans everything. Should v1.1 support scanning only changed files (git diff)?
5. **Severity calibration**: The context multiplier system needs real-world testing. Initial values are educated guesses based on research.

---

*This PRD is grounded in the VibeCheck Pattern Database (63 patterns, 12 categories), the Injection/XSS Deep Research Report, and the Security Frameworks Mapping — all produced from analysis of 9 academic papers, 14 industry reports, 15 real-world security incidents, and 4 major security frameworks.*
