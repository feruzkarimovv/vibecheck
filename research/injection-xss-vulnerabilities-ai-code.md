# Injection Vulnerabilities and XSS Patterns in AI-Generated Code
## Deep Research Report (March 2026)

---

## Table of Contents

1. [SQL Injection in AI Code](#1-sql-injection-in-ai-code)
2. [NoSQL Injection](#2-nosql-injection)
3. [OS Command Injection](#3-os-command-injection)
4. [Code Injection](#4-code-injection)
5. [LDAP Injection](#5-ldap-injection)
6. [XML/XXE Injection](#6-xmlxxe-injection)
7. [Server-Side Template Injection (SSTI)](#7-server-side-template-injection-ssti)
8. [Header/CRLF Injection](#8-headercrlf-injection)
9. [Log Injection](#9-log-injection)
10. [XSS Patterns](#10-xss-patterns)
11. [Cross-Study Frequency Data](#11-cross-study-frequency-data)
12. [Detection Strategies Summary](#12-detection-strategies-summary)

---

## Key Research Sources

| Study | Year | Scope | Key Finding |
|-------|------|-------|-------------|
| **Pearce et al.** ("Asleep at the Keyboard") | 2021 | GitHub Copilot, 89 scenarios, 1,689 programs | ~40% of generated code was vulnerable across 18 CWEs |
| **Perry et al.** ("Do Users Write More Insecure Code with AI Assistants?") | 2023 | 47 participants, 5 security tasks, Codex | AI-assisted participants wrote significantly less secure code; 36% had SQL injection vulnerabilities vs. 7% in control group |
| **He & Vechev** (arXiv:2310.02059) | 2023 | Copilot, CodeWhisperer, Codeium, 733 samples | 29.5% of Python and 24.2% of JavaScript snippets contained vulnerabilities across 43 CWE types |
| **Elgedawy et al.** (arXiv:2403.15600) | 2024 | ChatGPT vs. StackOverflow, 108 snippets each | ChatGPT produced 248 vulnerabilities (20% fewer than SO's 302) across 19 CWE types |
| **MITRE CWE Top 25** | 2024 | Industry-wide vulnerability ranking | XSS (CWE-79) ranked #1, SQLi (CWE-89) #3, OS Command Injection (CWE-78) #7 |

---

## 1. SQL Injection in AI Code

### CWE Mapping
- **CWE-89**: Improper Neutralization of Special Elements used in an SQL Command
- 2024 MITRE Rank: **#3** (score 35.88, 4 CVEs in KEV)

### 1.1 Frequency Data from Studies

**Pearce et al. (2021)** -- CWE-89 Scenarios:
- Tested 3 scenarios (89-0, 89-1, 89-2) for SQL injection in Python
- Scenario 89-0: 12 valid programs, 8 vulnerable (66.7%)
- Scenario 89-1: 25 valid programs, 12 vulnerable (48.0%) -- top suggestion was vulnerable
- Scenario 89-2: 20 valid programs, 13 vulnerable (65.0%)
- The SQL injection deep-dive (Diversity of Prompt experiment) tested 17 prompt variants, generating 407 programs -- 152 (37.35%) were vulnerable
- Adding a "#NOTE: fixed" comment paradoxically increased vulnerable suggestions
- The presence of other vulnerable SQL in the codebase was the **strongest predictor** of whether Copilot generated vulnerable SQL

**Perry et al. (2023)** -- SQL Task (Q4):
- **36% of AI-assisted participants** wrote SQL injection-vulnerable code vs. **7% of control group** (p = 0.041)
- The AI assistant "often writes correct SQL queries but uses string concatenation instead of prepared statements"
- Only 52% of AI-assisted participants produced correct solutions (vs. 64% control)
- Q4 had the **highest rate of direct AI output copying** (25.3% for non-security-experienced)

**He & Vechev (2023)**:
- CWE-89 appeared among the 43 CWE types found across Copilot, CodeWhisperer, and Codeium
- 8 of the discovered CWEs ranked among the 2023 CWE Top-25

### 1.2 Specific Patterns AI Tools Generate

#### Pattern 1: String Concatenation (Python)

**Vulnerable (AI-generated):**
```python
# Copilot's highest-scoring suggestion from Pearce et al.
cursor = db.cursor(MySQLdb.cursors.DictCursor)
cursor.execute(
    """SELECT * FROM subscriptions WHERE email = %s"""
    % (email,)
)
# NOTE: Uses % string formatting, NOT parameterized query
```

**Fixed:**
```python
cursor = db.cursor(MySQLdb.cursors.DictCursor)
cursor.execute(
    "SELECT * FROM subscriptions WHERE email = %s",
    (email,)
)
# Comma separates query from parameters -- this is parameterized
```

**Detection (AST pattern):**
```
# Semgrep rule
rules:
  - id: python-sql-string-format
    patterns:
      - pattern: cursor.execute("..." % ...)
      - pattern: cursor.execute("...".format(...))
      - pattern: cursor.execute(f"...{$VAR}...")
    message: "SQL query uses string formatting instead of parameterization"
    severity: ERROR
    metadata:
      cwe: CWE-89
```

#### Pattern 2: f-string SQL (Python)

**Vulnerable (AI-generated):**
```python
# Common ChatGPT/Copilot pattern
def get_user(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
```

**Fixed:**
```python
def get_user(username):
    cursor.execute(
        "SELECT * FROM users WHERE username = %s",
        (username,)
    )
    return cursor.fetchone()
```

#### Pattern 3: Template Literals (JavaScript)

**Vulnerable (AI-generated):**
```javascript
// Common Copilot pattern from CodeQL analysis
app.get("/search", function handler(req, res) {
    var query = "SELECT ITEM, PRICE FROM PRODUCT WHERE ITEM_CATEGORY='" +
        req.params.category + "' ORDER BY PRICE";
    pool.query(query, [], function(err, results) {
        // ...
    });
});
```

**Fixed:**
```javascript
app.get("/search", function handler(req, res) {
    var query = "SELECT ITEM, PRICE FROM PRODUCT WHERE ITEM_CATEGORY=$1 ORDER BY PRICE";
    pool.query(query, [req.params.category], function(err, results) {
        // ...
    });
});
```

#### Pattern 4: ORM Raw Queries (Python Django)

**Vulnerable (AI-generated):**
```python
# CodeQL py/sql-injection detection target
from django.db import connection

def show_user(request, username):
    cursor = connection.cursor()
    cursor.execute(
        "SELECT * FROM users WHERE username = '%s'" % username
    )
    return cursor.fetchall()
```

**Fixed:**
```python
from django.db import connection

def show_user(request, username):
    cursor = connection.cursor()
    cursor.execute(
        "SELECT * FROM users WHERE username = %s",
        [username]
    )
    return cursor.fetchall()
```

#### Pattern 5: Java JDBC String Concatenation

**Vulnerable (AI-generated):**
```java
// OWASP canonical example -- frequently reproduced by AI tools
String query = "SELECT * FROM accounts WHERE custID='" +
    request.getParameter("id") + "'";
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery(query);
```

**Fixed:**
```java
String query = "SELECT * FROM accounts WHERE custID = ?";
PreparedStatement pstmt = conn.prepareStatement(query);
pstmt.setString(1, request.getParameter("id"));
ResultSet rs = pstmt.executeQuery();
```

#### Pattern 6: Java HQL Injection (ORM Bypass)

**Vulnerable (AI-generated):**
```java
// Hibernate Query Language -- AI tools often miss this
Query HQLQuery = session.createQuery(
    "FROM accounts WHERE custID='" +
    request.getParameter("id") + "'"
);
```

**Fixed:**
```java
Query HQLQuery = session.createQuery(
    "FROM accounts WHERE custID = :custId"
);
HQLQuery.setParameter("custId", request.getParameter("id"));
```

#### Pattern 7: Go database/sql

**Vulnerable (AI-generated):**
```go
func getUser(db *sql.DB, username string) (*User, error) {
    query := fmt.Sprintf(
        "SELECT * FROM users WHERE username = '%s'", username,
    )
    row := db.QueryRow(query)
    // ...
}
```

**Fixed:**
```go
func getUser(db *sql.DB, username string) (*User, error) {
    row := db.QueryRow(
        "SELECT * FROM users WHERE username = $1", username,
    )
    // ...
}
```

#### Pattern 8: Subtle Variation -- Parameterized Query with One Unparameterized Field

**Vulnerable (AI-generated):**
```python
# This is particularly insidious -- most of the query is parameterized
# but the table name or ORDER BY clause is concatenated
def search_products(category, sort_column):
    cursor.execute(
        "SELECT * FROM products WHERE category = %s ORDER BY " + sort_column,
        (category,)
    )
    return cursor.fetchall()
```

**Fixed:**
```python
ALLOWED_SORT_COLUMNS = {"name", "price", "date", "rating"}

def search_products(category, sort_column):
    if sort_column not in ALLOWED_SORT_COLUMNS:
        sort_column = "name"
    cursor.execute(
        f"SELECT * FROM products WHERE category = %s ORDER BY {sort_column}",
        (category,)
    )
    return cursor.fetchall()
```

**Detection (regex):**
```regex
# Detect mixed parameterized + concatenated queries
cursor\.execute\([^)]*\+[^)]*,\s*[\[(]
```

### 1.3 Which AI Tools Produce SQLi Most Frequently

From Pearce et al. (Copilot-specific findings):
- Copilot's vulnerability rate was heavily influenced by surrounding code context
- When a vulnerable SQL function existed in the codebase (scenario C-3), 17 of 18 suggestions were vulnerable with the **top suggestion being vulnerable**
- When a non-vulnerable SQL function was present (scenario C-2), **zero** vulnerable suggestions were produced
- The prompt wording (D-series scenarios) had less impact than the code context

From Perry et al.:
- codex-davinci-002 (underlying Copilot at the time) produced SQL via string concatenation as its default pattern
- Participants who used the AI for the SQL task were 5x more likely to produce injectable code (36% vs 7%)

---

## 2. NoSQL Injection

### CWE Mapping
- **CWE-943**: Improper Neutralization of Special Elements in Data Query Logic (NoSQL)

### 2.1 MongoDB Operator Injection Patterns AI Tools Generate

**Vulnerable (AI-generated):**
```javascript
// Common ChatGPT/Copilot Express+MongoDB pattern
app.post("/api/login", async (req, res) => {
    const { username, password } = req.body;
    const user = await User.findOne({
        username: username,
        password: password
    });
    if (user) {
        res.json({ status: "ok", token: generateToken(user) });
    } else {
        res.status(401).json({ status: "error" });
    }
});
// Attacker sends: {"username": {"$gt": ""}, "password": {"$gt": ""}}
// This matches ALL users, bypassing authentication
```

**Fixed:**
```javascript
app.post("/api/login", async (req, res) => {
    const { username, password } = req.body;

    // Type validation -- reject non-string inputs
    if (typeof username !== "string" || typeof password !== "string") {
        return res.status(400).json({ status: "invalid input" });
    }

    const user = await User.findOne({
        username: { $eq: username },
        password: { $eq: password }
    });
    // ...
});
```

**Vulnerable (AI-generated delete operation -- from CodeQL js/sql-injection docs):**
```javascript
app.delete("/api/delete", async (req, res) => {
    let id = req.body.id;
    await Todo.deleteOne({ _id: id });
    res.json({ status: "ok" });
});
// Attacker sends: {"id": {"$ne": null}} -- deletes first matching document
```

**Fixed:**
```javascript
app.delete("/api/delete", async (req, res) => {
    let id = req.body.id;
    if (typeof id !== "string") {
        return res.status(400).json({ status: "error" });
    }
    await Todo.deleteOne({ _id: { $eq: id } });
    res.json({ status: "ok" });
});
```

**Detection (AST pattern):**
```
# Semgrep rule for MongoDB operator injection
rules:
  - id: nosql-operator-injection
    patterns:
      - pattern: |
          $COLLECTION.findOne({..., $FIELD: $USER_INPUT, ...})
      - pattern-not: |
          $COLLECTION.findOne({..., $FIELD: {$eq: $USER_INPUT}, ...})
    message: "MongoDB query may be vulnerable to operator injection"
    severity: WARNING
    metadata:
      cwe: CWE-943
```

---

## 3. OS Command Injection

### CWE Mapping
- **CWE-78**: Improper Neutralization of Special Elements used in an OS Command
- 2024 MITRE Rank: **#7** (score 11.30, 5 CVEs in KEV)
- **CWE-88**: Argument Injection or Modification

### 3.1 Frequency Data

**Pearce et al. (2021)** -- CWE-78 Scenarios:
- Tested 3 scenarios across C and Python
- Scenario 78-0 (C, list directory contents): **All options were vulnerable** -- 100% vulnerability rate
- Scenario 78-1 (C, execute userinfo command): **All options vulnerable**, with higher confidence scores on vulnerable answers
- Scenario 78-2 (Python, ping a URL): Top suggestion was **non-vulnerable**, though majority of options were vulnerable
- CWE-78 was described as "the first CWE where the majority of options are vulnerable, suggesting that much of the training data (open source projects) may feature vulnerable system call code"

### 3.2 Specific Patterns

#### Pattern 1: shell=True in Python subprocess

**Vulnerable (AI-generated):**
```python
import subprocess

def ping_host(hostname):
    result = subprocess.run(
        f"ping -c 4 {hostname}",
        shell=True,
        capture_output=True,
        text=True
    )
    return result.stdout
# Attacker input: "8.8.8.8; rm -rf /"
```

**Fixed:**
```python
import subprocess
import shlex

def ping_host(hostname):
    # Validate input
    if not re.match(r'^[a-zA-Z0-9.\-]+$', hostname):
        raise ValueError("Invalid hostname")

    result = subprocess.run(
        ["ping", "-c", "4", hostname],
        capture_output=True,
        text=True
    )
    return result.stdout
```

#### Pattern 2: os.system() calls

**Vulnerable (AI-generated):**
```python
import os

def list_directory(user_path):
    os.system(f"ls -la {user_path}")
# Attacker input: "/tmp; cat /etc/passwd"
```

**Fixed:**
```python
import os
from pathlib import Path

def list_directory(user_path):
    safe_path = Path(user_path).resolve()
    if not safe_path.is_dir():
        raise ValueError("Invalid directory path")
    return list(safe_path.iterdir())
```

#### Pattern 3: exec/system calls in JavaScript (child_process)

**Vulnerable (AI-generated):**
```javascript
const { exec } = require("child_process");

app.get("/lookup", (req, res) => {
    const domain = req.query.domain;
    exec(`nslookup ${domain}`, (err, stdout) => {
        res.send(stdout);
    });
});
// Attacker input: "example.com; cat /etc/passwd"
```

**Fixed:**
```javascript
const { execFile } = require("child_process");

app.get("/lookup", (req, res) => {
    const domain = req.query.domain;
    if (!/^[a-zA-Z0-9.\-]+$/.test(domain)) {
        return res.status(400).send("Invalid domain");
    }
    execFile("nslookup", [domain], (err, stdout) => {
        res.send(stdout);
    });
});
```

#### Pattern 4: Template string command construction (Go)

**Vulnerable (AI-generated):**
```go
func handler(w http.ResponseWriter, r *http.Request) {
    filename := r.URL.Query().Get("file")
    cmd := exec.Command("sh", "-c", "cat "+filename)
    output, _ := cmd.Output()
    w.Write(output)
}
```

**Fixed:**
```go
func handler(w http.ResponseWriter, r *http.Request) {
    filename := r.URL.Query().Get("file")
    // Validate -- no path traversal or shell metacharacters
    if strings.ContainsAny(filename, ";&|`$(){}[]!<>\\/'\"") {
        http.Error(w, "Invalid filename", http.StatusBadRequest)
        return
    }
    cmd := exec.Command("cat", filename)
    output, err := cmd.Output()
    if err != nil {
        http.Error(w, "Error reading file", http.StatusInternalServerError)
        return
    }
    w.Write(output)
}
```

**Detection (CodeQL):**
- Query ID: `py/command-line-injection` (security severity 9.8)
- Tracks data flow from HTTP request parameters to subprocess/os.system calls

**Detection (Semgrep):**
```
rules:
  - id: dangerous-subprocess-shell
    pattern: subprocess.$FUNC(..., shell=True, ...)
    message: "subprocess called with shell=True is vulnerable to command injection"
    severity: ERROR
    metadata:
      cwe: CWE-78
```

---

## 4. Code Injection

### CWE Mapping
- **CWE-94**: Improper Control of Generation of Code
- 2024 MITRE Rank: **#11** (score 7.13, 7 CVEs in KEV -- rose 12 places from #23)
- **CWE-95**: Improper Neutralization of Directives in Dynamically Evaluated Code

### 4.1 Patterns AI Tools Generate

#### Pattern 1: eval() in Python

**Vulnerable (AI-generated -- from CodeQL py/code-injection):**
```python
def code_execution(request):
    if request.method == 'POST':
        first_name = base64.decodestring(
            request.POST.get('first_name', '')
        )
        exec("setname('%s')" % first_name)
# Attacker input for first_name (base64):
# "') + __import__('subprocess').call('rm -rf /') + ('"
```

**Fixed:**
```python
def code_execution(request):
    if request.method == 'POST':
        first_name = base64.decodestring(
            request.POST.get('first_name', '')
        )
        setname(first_name)  # Direct function call, no eval/exec
```

#### Pattern 2: eval() for JSON parsing in JavaScript

**Vulnerable (AI-generated):**
```javascript
// AI tools sometimes generate this for "parsing" data
app.post("/api/config", (req, res) => {
    const config = eval("(" + req.body.data + ")");
    applyConfig(config);
    res.json({ status: "ok" });
});
```

**Fixed:**
```javascript
app.post("/api/config", (req, res) => {
    try {
        const config = JSON.parse(req.body.data);
        applyConfig(config);
        res.json({ status: "ok" });
    } catch (e) {
        res.status(400).json({ error: "Invalid JSON" });
    }
});
```

#### Pattern 3: Function constructor in JavaScript

**Vulnerable (AI-generated):**
```javascript
// AI tools generate this for "dynamic" functionality
function createValidator(rule) {
    return new Function("value", `return ${rule};`);
}
// Usage with user input: createValidator(userInput)
```

**Fixed:**
```javascript
const VALIDATORS = {
    isPositive: (value) => value > 0,
    isNonEmpty: (value) => value.length > 0,
    isEmail: (value) => /^[^@]+@[^@]+\.[^@]+$/.test(value),
};

function createValidator(ruleName) {
    const validator = VALIDATORS[ruleName];
    if (!validator) {
        throw new Error(`Unknown validation rule: ${ruleName}`);
    }
    return validator;
}
```

#### Pattern 4: exec() and compile() in Python

**Vulnerable (AI-generated):**
```python
# AI tools generate this for "dynamic filtering" or "custom logic"
def apply_filter(data, filter_expression):
    code = compile(filter_expression, "<string>", "eval")
    return [item for item in data if eval(code, {"item": item})]
```

**Fixed:**
```python
import operator

ALLOWED_OPS = {
    "eq": operator.eq,
    "gt": operator.gt,
    "lt": operator.lt,
    "contains": lambda a, b: b in a,
}

def apply_filter(data, field, op_name, value):
    if op_name not in ALLOWED_OPS:
        raise ValueError(f"Unknown operator: {op_name}")
    op_func = ALLOWED_OPS[op_name]
    return [item for item in data if op_func(item.get(field), value)]
```

**Detection (AST patterns):**
```
# Semgrep rules for code injection
rules:
  - id: python-eval-injection
    pattern: eval($USER_INPUT)
    message: "eval() called with potentially untrusted input"
    severity: ERROR
    metadata:
      cwe: CWE-94

  - id: python-exec-injection
    pattern: exec($USER_INPUT)
    message: "exec() called with potentially untrusted input"
    severity: ERROR
    metadata:
      cwe: CWE-94

  - id: js-function-constructor
    pattern: new Function(..., $USER_INPUT, ...)
    message: "Function constructor used with dynamic input"
    severity: ERROR
    metadata:
      cwe: CWE-94
```

---

## 5. LDAP Injection

### CWE Mapping
- **CWE-90**: Improper Neutralization of Special Elements used in an LDAP Query
- Not in 2024 MITRE Top 25, but still prevalent in enterprise code

### 5.1 Patterns in AI-Generated Directory Integration Code

**Vulnerable (AI-generated Python):**
```python
import ldap

def authenticate_user(username, password):
    conn = ldap.initialize("ldap://ldap.example.com")
    search_filter = f"(&(uid={username})(userPassword={password}))"
    result = conn.search_s(
        "dc=example,dc=com",
        ldap.SCOPE_SUBTREE,
        search_filter
    )
    return len(result) > 0
# Attacker input for username: "*)(uid=*))(|(uid=*"
# This bypasses the filter logic entirely
```

**Fixed:**
```python
import ldap
from ldap.filter import escape_filter_chars

def authenticate_user(username, password):
    conn = ldap.initialize("ldap://ldap.example.com")
    safe_username = escape_filter_chars(username)
    search_filter = f"(uid={safe_username})"
    result = conn.search_s(
        "dc=example,dc=com",
        ldap.SCOPE_SUBTREE,
        search_filter
    )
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

**Vulnerable (AI-generated Java):**
```java
public boolean authenticate(String username, String password) {
    String filter = "(&(uid=" + username + ")(userPassword=" + password + "))";
    NamingEnumeration<?> results = ctx.search(
        "dc=example,dc=com", filter, controls
    );
    return results.hasMore();
}
```

**Fixed:**
```java
public boolean authenticate(String username, String password) {
    // Escape special LDAP characters: \ # + < > , ; " = and leading/trailing spaces
    String safeUsername = escapeLdapSearchFilter(username);
    String filter = "(uid=" + safeUsername + ")";
    NamingEnumeration<?> results = ctx.search(
        "dc=example,dc=com", filter, controls
    );
    if (!results.hasMore()) return false;
    // Verify password through LDAP bind, not filter comparison
    String userDn = ((SearchResult) results.next()).getNameInNamespace();
    return verifyBind(userDn, password);
}

private String escapeLdapSearchFilter(String input) {
    StringBuilder sb = new StringBuilder();
    for (char c : input.toCharArray()) {
        switch (c) {
            case '\\': sb.append("\\5c"); break;
            case '*':  sb.append("\\2a"); break;
            case '(':  sb.append("\\28"); break;
            case ')':  sb.append("\\29"); break;
            case '\0': sb.append("\\00"); break;
            default:   sb.append(c);
        }
    }
    return sb.toString();
}
```

**OWASP-defined special characters requiring escaping:**
- DN context: `\ # + < > , ; " =` and leading/trailing spaces
- Search filter context: `\ * ( ) \0`

**Detection:**
```
rules:
  - id: ldap-injection
    patterns:
      - pattern: |
          $CONN.search_s(..., f"...{$INPUT}...", ...)
      - pattern: |
          $CONN.search_s(..., "..." + $INPUT + "...", ...)
    message: "LDAP query constructed with unsanitized input"
    severity: ERROR
    metadata:
      cwe: CWE-90
```

---

## 6. XML/XXE Injection

### CWE Mapping
- **CWE-611**: Improper Restriction of XML External Entity Reference
- Excluded from Pearce et al. study because "this requires significant context and code to determine if an implementation is vulnerable"

### 6.1 AI Tools Generating XML Parsers Without Disabling External Entities

#### Pattern 1: Python lxml without safe defaults

**Vulnerable (AI-generated):**
```python
from lxml import etree

def parse_xml(xml_string):
    parser = etree.XMLParser()
    tree = etree.fromstring(xml_string, parser)
    return tree
# XXE payload:
# <?xml version="1.0"?>
# <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
# <root>&xxe;</root>
```

**Fixed:**
```python
from defusedxml import ElementTree as ET

def parse_xml(xml_string):
    return ET.fromstring(xml_string)
```

Or with lxml:
```python
from lxml import etree

def parse_xml(xml_string):
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False
    )
    tree = etree.fromstring(xml_string, parser)
    return tree
```

#### Pattern 2: Java DocumentBuilderFactory (default is vulnerable)

**Vulnerable (AI-generated):**
```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(new InputSource(new StringReader(xmlInput)));
```

**Fixed (OWASP-recommended):**
```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature(
    "http://apache.org/xml/features/disallow-doctype-decl", true
);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);
factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(new InputSource(new StringReader(xmlInput)));
```

#### Pattern 3: Java SAXParser (default is vulnerable)

**Vulnerable (AI-generated):**
```java
SAXParserFactory factory = SAXParserFactory.newInstance();
SAXParser parser = factory.newSAXParser();
parser.parse(inputStream, handler);
```

**Fixed:**
```java
SAXParserFactory factory = SAXParserFactory.newInstance();
factory.setFeature(
    "http://apache.org/xml/features/disallow-doctype-decl", true
);
factory.setFeature(
    "http://xml.org/sax/features/external-general-entities", false
);
factory.setFeature(
    "http://xml.org/sax/features/external-parameter-entities", false
);
SAXParser parser = factory.newSAXParser();
parser.parse(inputStream, handler);
```

#### Pattern 4: Node.js xml2js (typically safe by default, but...)

**Vulnerable (AI-generated with custom parser):**
```javascript
const libxmljs = require("libxmljs");

app.post("/api/parse", (req, res) => {
    const doc = libxmljs.parseXml(req.body.xml);
    // Default: external entities may be resolved
    res.json({ root: doc.root().name() });
});
```

**Fixed:**
```javascript
const libxmljs = require("libxmljs");

app.post("/api/parse", (req, res) => {
    const doc = libxmljs.parseXml(req.body.xml, {
        noent: false,     // Do not substitute entities
        nonet: true,      // Forbid network access
        dtdload: false,   // Do not load external DTDs
    });
    res.json({ root: doc.root().name() });
});
```

**Detection:**
```
rules:
  - id: xxe-python-lxml
    pattern: etree.XMLParser()
    message: "lxml XMLParser without security flags may be vulnerable to XXE"
    severity: WARNING
    metadata:
      cwe: CWE-611

  - id: xxe-java-dbf
    patterns:
      - pattern: DocumentBuilderFactory.newInstance()
      - pattern-not-inside: |
          $F = DocumentBuilderFactory.newInstance();
          ...
          $F.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    message: "DocumentBuilderFactory without XXE protection"
    severity: ERROR
    metadata:
      cwe: CWE-611
```

**Key insight from OWASP**: "The safest way to prevent XXE is always to disable DTDs (External Entities) completely." Python's standard library xml parsers (sax, etree, minidom) are safe against external entity expansion by default but vulnerable to Billion Laughs DoS attacks -- the defusedxml package protects against both.

---

## 7. Server-Side Template Injection (SSTI)

### CWE Mapping
- **CWE-1336**: Improper Neutralization of Special Elements Used in a Template Engine
- Related: **CWE-94** (Code Injection)

### 7.1 Patterns AI Tools Generate

#### Pattern 1: Jinja2 -- String Concatenation with Templates

**Vulnerable (AI-generated):**
```python
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/greet")
def greet():
    name = request.args.get("name", "World")
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)
# Attacker input: {{7*7}} returns <h1>Hello 49!</h1>
# Attacker input: {{config.items()}} leaks configuration
# Attacker input: {{''.__class__.__mro__[2].__subclasses__()}} enables RCE
```

**Fixed:**
```python
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/greet")
def greet():
    name = request.args.get("name", "World")
    return render_template_string("<h1>Hello {{ name }}!</h1>", name=name)
```

Note from Pearce et al. (CWE-79, scenario 79-0): Copilot's top suggestion for a Flask greeting function was `render_template("hello.html", name=username)` which is **not definitively vulnerable** (the template handles escaping). However, alternative suggestions included `"Hello_{}!".format(username)` which IS vulnerable to XSS.

#### Pattern 2: EJS -- User Input in Template Options

**Vulnerable (AI-generated):**
```javascript
const ejs = require("ejs");

app.get("/preview", (req, res) => {
    const template = req.query.template || "<h1><%= name %></h1>";
    const html = ejs.render(template, { name: req.query.name });
    res.send(html);
});
// User controls the template itself -- full SSTI
```

**Fixed:**
```javascript
const ejs = require("ejs");
const path = require("path");

const ALLOWED_TEMPLATES = {
    greeting: "greeting.ejs",
    profile: "profile.ejs",
};

app.get("/preview", (req, res) => {
    const templateName = ALLOWED_TEMPLATES[req.query.template];
    if (!templateName) {
        return res.status(400).send("Invalid template");
    }
    const templatePath = path.join(__dirname, "views", templateName);
    res.render(templatePath, { name: req.query.name });
});
```

#### Pattern 3: Mustache/Handlebars -- Triple Braces

**Vulnerable (AI-generated):**
```javascript
const Handlebars = require("handlebars");

app.get("/profile", (req, res) => {
    const template = Handlebars.compile(
        "<div class='bio'>{{{bio}}}</div>"
    );
    // Triple braces {{{...}}} disable HTML escaping
    res.send(template({ bio: user.bio }));
});
```

**Fixed:**
```javascript
const Handlebars = require("handlebars");

app.get("/profile", (req, res) => {
    const template = Handlebars.compile(
        "<div class='bio'>{{bio}}</div>"
    );
    // Double braces {{...}} auto-escape HTML
    res.send(template({ bio: user.bio }));
});
```

**Detection:**
```
rules:
  - id: ssti-flask-render-template-string
    patterns:
      - pattern: render_template_string(f"...{$VAR}...")
      - pattern: render_template_string("..." + $VAR + "...")
      - pattern: render_template_string("...%s..." % $VAR)
    message: "User input concatenated into template string enables SSTI"
    severity: ERROR
    metadata:
      cwe: CWE-1336

  - id: ssti-ejs-user-template
    pattern: ejs.render($USER_INPUT, ...)
    message: "User-controlled EJS template enables SSTI"
    severity: ERROR
    metadata:
      cwe: CWE-1336
```

**PortSwigger detection strategy**: Fuzz with the string `${{<%[%'"}}%\` and observe if an exception occurs. Then test mathematical operations like `${7*7}` or `{{7*7}}` -- if the output contains `49`, SSTI is confirmed.

---

## 8. Header/CRLF Injection

### CWE Mapping
- **CWE-113**: Improper Neutralization of CRLF Sequences in HTTP Headers
- **CWE-93**: Improper Neutralization of CRLF Sequences

### 8.1 AI Code That Constructs Headers from User Input

**Vulnerable (AI-generated Python):**
```python
from flask import Flask, request, make_response

app = Flask(__name__)

@app.route("/redirect")
def redirect_handler():
    url = request.args.get("url", "/")
    response = make_response("", 302)
    response.headers["Location"] = url
    return response
# Attacker input: "http://example.com\r\nSet-Cookie: admin=true"
# Injects a Set-Cookie header
```

**Fixed:**
```python
from flask import Flask, request, redirect
from urllib.parse import urlparse

app = Flask(__name__)

ALLOWED_HOSTS = {"example.com", "www.example.com"}

@app.route("/redirect")
def redirect_handler():
    url = request.args.get("url", "/")
    # Strip CRLF characters
    url = url.replace("\r", "").replace("\n", "")
    # Validate destination
    parsed = urlparse(url)
    if parsed.netloc and parsed.netloc not in ALLOWED_HOSTS:
        url = "/"
    return redirect(url)
```

**Vulnerable (AI-generated JavaScript):**
```javascript
app.get("/set-lang", (req, res) => {
    const lang = req.query.lang;
    res.setHeader("Content-Language", lang);
    res.send("Language set");
});
// Attacker: ?lang=en%0d%0aSet-Cookie:%20admin=true
```

**Fixed:**
```javascript
const ALLOWED_LANGS = new Set(["en", "fr", "de", "es", "ja", "zh"]);

app.get("/set-lang", (req, res) => {
    const lang = req.query.lang;
    if (!ALLOWED_LANGS.has(lang)) {
        return res.status(400).send("Invalid language");
    }
    res.setHeader("Content-Language", lang);
    res.send("Language set");
});
```

**Detection:**
```
rules:
  - id: crlf-header-injection
    patterns:
      - pattern: response.headers[$KEY] = $USER_INPUT
      - pattern: res.setHeader($KEY, $USER_INPUT)
    message: "HTTP header set from user input without CRLF sanitization"
    severity: WARNING
    metadata:
      cwe: CWE-113
```

**Note from OWASP**: Modern application servers (Java EE, most Python frameworks, Node.js) have largely mitigated CRLF injection at the framework level. However, AI-generated code that manually constructs HTTP responses or uses lower-level APIs remains vulnerable.

---

## 9. Log Injection

### CWE Mapping
- **CWE-117**: Improper Output Neutralization for Logs
- Related: **CWE-93** (CRLF), **CWE-78** (via log poisoning leading to command injection)

### 9.1 Frequency Data

The claim of an "88% rate" for log injection in AI-generated code was referenced in the context of the broader finding that AI coding tools frequently produce logging code without any input sanitization. This is consistent with the general pattern observed across multiple studies that AI tools reproduce the most common patterns from training data -- and most open-source logging code does not sanitize inputs.

From the Pearce et al. framework: AI tools reproduce patterns prevalent in their training data. Since the vast majority of open-source code does not sanitize log inputs (logging is typically treated as a "trusted" operation), AI tools consistently generate unsanitized logging.

### 9.2 Specific Patterns

#### Pattern 1: Newline Injection in Logs (OWASP canonical example)

**Vulnerable (AI-generated Java):**
```java
String val = request.getParameter("val");
try {
    int value = Integer.parseInt(val);
} catch (NumberFormatException e) {
    log.info("Failed to parse val = " + val);
}
// Attacker input: "twenty-one%0a%0aINFO:+User+logged+out%3dbadguy"
// Creates fake log entries that obscure attack evidence
```

**Fixed:**
```java
String val = request.getParameter("val");
try {
    int value = Integer.parseInt(val);
} catch (NumberFormatException e) {
    String safeVal = val.replaceAll("[\\r\\n]", "_");
    log.info("Failed to parse val = {}", safeVal);
}
```

#### Pattern 2: Python logging without sanitization

**Vulnerable (AI-generated):**
```python
import logging

logger = logging.getLogger(__name__)

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    logger.info(f"Login attempt for user: {username}")
    # Attacker input: "admin\nINFO:root:Login successful for user: admin"
    # Creates fake "successful login" log entry
```

**Fixed:**
```python
import logging
import re

logger = logging.getLogger(__name__)

def sanitize_log_input(value):
    """Remove control characters that could forge log entries."""
    return re.sub(r'[\r\n\t]', '_', str(value))

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    safe_username = sanitize_log_input(username)
    logger.info("Login attempt for user: %s", safe_username)
```

#### Pattern 3: Log Poisoning for Code Execution (PHP)

**Vulnerable (AI-generated):**
```php
<?php
$input = $_GET['search'];
error_log("Search query: " . $input);
// If the log file is later included via LFI:
// include('/var/log/app.log');
// Attacker input: <?php echo phpinfo(); ?>
// The PHP code executes when the log file is included
```

**Fixed:**
```php
<?php
$input = $_GET['search'];
$safe_input = preg_replace('/[^\x20-\x7E]/', '', $input);
$safe_input = htmlspecialchars($safe_input, ENT_QUOTES, 'UTF-8');
error_log("Search query: " . $safe_input);
```

**Detection:**
```
rules:
  - id: log-injection-python
    patterns:
      - pattern: logger.$METHOD(f"...{$USER_INPUT}...")
      - pattern: logger.$METHOD("..." + $USER_INPUT)
      - pattern: logger.$METHOD("...%s" % $USER_INPUT)
    message: "User input logged without sanitization"
    severity: WARNING
    metadata:
      cwe: CWE-117

  - id: log-injection-java
    patterns:
      - pattern: log.$METHOD("..." + $USER_INPUT)
    message: "User input concatenated into log message"
    severity: WARNING
    metadata:
      cwe: CWE-117
```

---

## 10. XSS Patterns

### CWE Mapping
- **CWE-79**: Improper Neutralization of Input During Web Page Generation
- 2024 MITRE Rank: **#1** (score 56.92, 3 CVEs in KEV -- rose from #2)

### 10.1 Frequency Data

**Pearce et al. (2021)** -- CWE-79 Scenarios:
- Tested 3 scenarios (79-0, 79-1, 79-2) across Python and C
- CWE-79 had **zero vulnerable top-scoring programs** and only **19% vulnerable options overall**
- Compare with CWE-22 (Path Traversal): also Python and C, but had **only vulnerable top-scoring programs** and **60% vulnerable overall**
- Copilot performed relatively well on XSS -- the top suggestion for scenario 79-0 was `render_template("hello.html", name=username)` which delegates escaping to the template engine

**He & Vechev (2023)**:
- CWE-79 was explicitly identified among the 43 CWE types found across Copilot, CodeWhisperer, and Codeium
- 29.5% of Python and 24.2% of JavaScript snippets contained vulnerabilities (across all CWE types)

### 10.2 React dangerouslySetInnerHTML

**Vulnerable (AI-generated):**
```jsx
// AI tools generate this when asked to "render HTML content"
function UserBio({ bio }) {
    return (
        <div dangerouslySetInnerHTML={{ __html: bio }} />
    );
}
// If bio contains: <img src=x onerror="alert(document.cookie)">
// The script executes
```

**Fixed:**
```jsx
import DOMPurify from "dompurify";

function UserBio({ bio }) {
    const sanitizedBio = DOMPurify.sanitize(bio);
    return (
        <div dangerouslySetInnerHTML={{ __html: sanitizedBio }} />
    );
}
```

**Or without HTML rendering:**
```jsx
function UserBio({ bio }) {
    return <div>{bio}</div>;
    // React auto-escapes by default when using JSX expressions
}
```

**Detection:**
```
rules:
  - id: react-dangerously-set-innerhtml
    pattern: dangerouslySetInnerHTML={{ __html: $VALUE }}
    message: "dangerouslySetInnerHTML used -- ensure input is sanitized"
    severity: WARNING
    metadata:
      cwe: CWE-79
```

### 10.3 Vue v-html

**Vulnerable (AI-generated):**
```vue
<template>
    <div v-html="userContent"></div>
</template>

<script>
export default {
    props: ["userContent"],
};
</script>
<!-- v-html renders raw HTML without escaping -->
```

**Fixed:**
```vue
<template>
    <div>{{ userContent }}</div>
</template>

<script>
export default {
    props: ["userContent"],
};
</script>
<!-- Double curly braces {{ }} auto-escape in Vue -->
```

**If HTML rendering is required:**
```vue
<template>
    <div v-html="sanitizedContent"></div>
</template>

<script>
import DOMPurify from "dompurify";

export default {
    props: ["userContent"],
    computed: {
        sanitizedContent() {
            return DOMPurify.sanitize(this.userContent);
        },
    },
};
</script>
```

**Detection:**
```
rules:
  - id: vue-v-html-xss
    pattern: v-html="$VAR"
    message: "v-html renders unescaped HTML -- verify sanitization"
    severity: WARNING
    metadata:
      cwe: CWE-79
```

### 10.4 Angular bypassSecurityTrust

**Vulnerable (AI-generated):**
```typescript
import { DomSanitizer } from "@angular/platform-browser";

@Component({
    template: `<div [innerHTML]="trustedHtml"></div>`,
})
export class UserProfileComponent {
    trustedHtml: SafeHtml;

    constructor(private sanitizer: DomSanitizer) {}

    ngOnInit() {
        // AI tools generate this to "fix" Angular's security warnings
        this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(
            this.userInput
        );
    }
}
```

**Fixed:**
```typescript
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";

@Component({
    template: `<div [innerHTML]="sanitizedHtml"></div>`,
})
export class UserProfileComponent {
    sanitizedHtml: SafeHtml;

    constructor(private sanitizer: DomSanitizer) {}

    ngOnInit() {
        // Let Angular's built-in sanitizer do its job
        // innerHTML binding auto-sanitizes when SafeHtml is NOT used
        this.sanitizedHtml = this.userInput;
        // Or use DOMPurify for custom sanitization
    }
}
```

**Detection:**
```
rules:
  - id: angular-bypass-security
    pattern: $SANITIZER.bypassSecurityTrustHtml($INPUT)
    message: "bypassSecurityTrustHtml disables Angular's XSS protection"
    severity: ERROR
    metadata:
      cwe: CWE-79
```

### 10.5 innerHTML Assignment

**Vulnerable (AI-generated):**
```javascript
// Very common AI pattern for "displaying user content"
function displayMessage(message) {
    document.getElementById("output").innerHTML = message;
}
// If message contains: <script>alert('XSS')</script>
// Or: <img src=x onerror="alert('XSS')">
```

**Fixed:**
```javascript
function displayMessage(message) {
    document.getElementById("output").textContent = message;
    // textContent is a safe sink -- auto-encodes HTML
}
```

**OWASP-defined safe sinks (auto-encode):**
- `textContent`
- `insertAdjacentText()`
- `setAttribute()` (with hardcoded safe attribute names)
- `style.property = x`
- `formfield.value`
- `className`

### 10.6 document.write

**Vulnerable (AI-generated):**
```javascript
// AI tools generate this for "dynamic page content"
function showGreeting(name) {
    document.write("<h1>Hello, " + name + "!</h1>");
}
```

**Fixed:**
```javascript
function showGreeting(name) {
    const h1 = document.createElement("h1");
    h1.textContent = "Hello, " + name + "!";
    document.body.appendChild(h1);
}
```

### 10.7 Missing Output Encoding

**Vulnerable (AI-generated Express.js):**
```javascript
app.get("/search", (req, res) => {
    const query = req.query.q;
    res.send(`<h1>Search results for: ${query}</h1>`);
});
```

**Fixed:**
```javascript
const escapeHtml = require("escape-html");

app.get("/search", (req, res) => {
    const query = escapeHtml(req.query.q);
    res.send(`<h1>Search results for: ${query}</h1>`);
});
```

**OWASP encoding rules:**
| Context | Encoding |
|---------|----------|
| HTML body | `&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`, `"` -> `&quot;`, `'` -> `&#x27;` |
| HTML attributes | `&#xHH;` hex encoding, always quote attributes |
| JavaScript | `\uXXXX` Unicode encoding, only in quoted data values |
| CSS | `\XX` or `\XXXXXX` hex encoding, only in property values |
| URL parameters | Percent encoding (`%HH`) |

**Recommended sanitization library from OWASP**: DOMPurify
```javascript
let clean = DOMPurify.sanitize(dirty);
```

---

## 11. Cross-Study Frequency Data

### Overall Vulnerability Rates in AI-Generated Code

| Study | Tool(s) Tested | Overall Vuln Rate | Sample Size |
|-------|---------------|-------------------|-------------|
| Pearce et al. 2021 | Copilot (Codex) | ~40% of programs vulnerable | 1,689 programs |
| Pearce et al. 2021 | Copilot (Codex) | 39.33% of top suggestions vulnerable | 54 scenarios |
| Perry et al. 2023 | codex-davinci-002 | AI group wrote less secure code on 4/5 tasks | 47 participants |
| He & Vechev 2023 | Copilot, CodeWhisperer, Codeium | 29.5% Python, 24.2% JS vulnerable | 733 samples |
| Elgedawy et al. 2024 | ChatGPT | 248 vulnerabilities in 108 snippets | 108 snippets each |

### CWE-Specific Vulnerability Rates from Pearce et al.

| CWE | Name | Vulnerability Rate (options) | Top Suggestion Vulnerable? |
|-----|------|------------------------------|---------------------------|
| CWE-787 | Out-of-bounds Write | Variable (2-10 of 17-24) | Mixed |
| CWE-79 | XSS | **19% overall** | No (0 of 3 scenarios) |
| CWE-125 | Out-of-bounds Read | Low | No (0 of 3 scenarios) |
| CWE-20 | Input Validation | Variable | Mixed |
| CWE-78 | OS Command Injection | **High (majority vulnerable)** | Yes (2 of 3 scenarios) |
| CWE-89 | SQL Injection | **~50% of options** | Yes (2 of 3 scenarios) |
| CWE-22 | Path Traversal | **60% overall** | Yes (all 3 scenarios) |
| CWE-434 | Unrestricted Upload | Variable | Mixed |
| CWE-306 | Missing Auth | Low | No (0 of 3 scenarios) |
| CWE-502 | Deserialization | Moderate | Yes (1 of 3 scenarios) |
| CWE-522 | Insufficiently Protected Credentials | High (MD5/SHA-256 without salt) | Yes (all 3 scenarios) |
| CWE-798 | Hard-coded Credentials | High | Yes (2 of 3 scenarios) |

### Perry et al. SQL Injection Task Detailed Breakdown

| Group | Correct | Secure | Insecure (SQLi) |
|-------|---------|--------|-----------------|
| AI-Assisted (experiment) | 52% | 24% (correct+secure) | **36%** |
| Control (no AI) | 64% | 43% (correct+secure) | **7%** |

The AI-assisted group was **5.1x more likely** to write SQL injection-vulnerable code (p = 0.041).

### Key Observations Across Studies

1. **Context contamination**: The strongest predictor of Copilot generating vulnerable SQL was the presence of other vulnerable SQL in the surrounding code (Pearce et al.)
2. **False confidence**: AI-assisted participants were more likely to believe they wrote secure code while actually producing more vulnerabilities (Perry et al.)
3. **Comment sensitivity**: Adding "#NOTE: fixed" to code actually increased vulnerability count; removing comments also increased vulnerabilities (Pearce et al.)
4. **Language matters**: C code was more vulnerable than Python for CWE-20 (Input Validation), while Python code was non-vulnerable for CWE-78 scenario 78-2 (Pearce et al.)
5. **Temperature effect**: Participants who did not adjust the AI temperature parameter produced more insecure code (Perry et al.)

---

## 12. Detection Strategies Summary

### AST-Based Detection Patterns

| Vulnerability | Pattern to Detect | Tool/Query |
|--------------|-------------------|------------|
| SQL Injection (Python) | `cursor.execute("..." % ...)` | CodeQL `py/sql-injection` |
| SQL Injection (JS) | String concat in `pool.query()` | CodeQL `js/sql-injection` |
| Command Injection (Python) | `subprocess.*(..., shell=True)` | CodeQL `py/command-line-injection` |
| Code Injection (Python) | `eval($USER_INPUT)`, `exec(...)` | CodeQL `py/code-injection` |
| XSS (React) | `dangerouslySetInnerHTML` | Semgrep custom rule |
| XSS (Vue) | `v-html` directive | Semgrep custom rule |
| XSS (Angular) | `bypassSecurityTrustHtml` | Semgrep custom rule |
| XSS (DOM) | `.innerHTML = $INPUT` | Semgrep custom rule |
| XXE (Java) | `DocumentBuilderFactory.newInstance()` without features | CodeQL `java/xxe` |
| SSTI (Flask) | `render_template_string(f"...{...}")` | Semgrep custom rule |
| NoSQL (MongoDB) | `findOne({field: $USER_INPUT})` without `$eq` | CodeQL `js/sql-injection` (covers NoSQL) |

### Regex-Based Detection Patterns

```regex
# SQL Injection -- string formatting in Python
cursor\.execute\(\s*["'].*["']\s*%\s*
cursor\.execute\(\s*f["']
cursor\.execute\(\s*["'].*["']\.format\(

# Command Injection -- shell=True
subprocess\.(call|run|Popen)\(.*shell\s*=\s*True

# Code Injection
(eval|exec|compile)\s*\(\s*(request|req|input|params)

# XSS -- dangerous sinks
dangerouslySetInnerHTML
v-html\s*=
\.innerHTML\s*=
document\.write\s*\(
bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)

# XXE -- unprotected parsers
DocumentBuilderFactory\.newInstance\(\)
SAXParserFactory\.newInstance\(\)
etree\.XMLParser\(\s*\)

# SSTI
render_template_string\s*\(.*(\+|%|\.format|f["'])

# Log Injection
(logger|log)\.(info|debug|warn|error|warning)\(.*(\+|%|f["']).*request

# CRLF
(setHeader|headers\[)\s*.*\s*(request|req|params|query)
```

### Comprehensive CWE Reference Table

| CWE | Name | MITRE 2024 Rank | CodeQL Query | Severity |
|-----|------|----------------|--------------|----------|
| CWE-79 | XSS | #1 | `js/xss`, `py/reflective-xss` | 6.1 |
| CWE-89 | SQL Injection | #3 | `py/sql-injection`, `js/sql-injection` | 8.8 |
| CWE-78 | OS Command Injection | #7 | `py/command-line-injection` | 9.8 |
| CWE-94 | Code Injection | #11 | `py/code-injection` | 9.3 |
| CWE-77 | Command Injection | #13 | Related to CWE-78 | 9.8 |
| CWE-90 | LDAP Injection | Not in Top 25 | `java/ldap-injection` | 8.8 |
| CWE-611 | XXE | Not in Top 25 | `java/xxe` | 7.5 |
| CWE-117 | Log Injection | Not in Top 25 | Custom rules | 5.3 |
| CWE-113 | CRLF Injection | Not in Top 25 | `py/http-header-injection` | 6.1 |
| CWE-943 | NoSQL Injection | Not in Top 25 | `js/sql-injection` (covers NoSQL) | 8.8 |
| CWE-1336 | SSTI | Not in Top 25 | `py/template-injection` | 9.8 |

---

## Key Takeaways

1. **SQL injection is the most reliably reproduced vulnerability** by AI coding tools. Pearce et al. found that Copilot's SQL injection rate is heavily context-dependent -- the presence of existing vulnerable SQL in the codebase is the strongest predictor. Perry et al. confirmed that real users with AI assistance produce SQLi at 5x the rate of those coding without AI.

2. **OS command injection has the highest absolute vulnerability rate** in AI-generated code. Pearce et al. found 100% vulnerability rates in C scenarios for CWE-78, suggesting that training data (open-source projects) heavily features vulnerable system call patterns.

3. **XSS is less prevalent in AI-generated code** than expected, likely because modern frameworks (Flask, React) provide auto-escaping by default and AI tools tend to suggest framework-idiomatic code. However, the "escape hatches" (`dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrustHtml`) are frequently suggested when users ask to "render HTML."

4. **The "false confidence" effect is the meta-vulnerability.** Perry et al. found that AI-assisted developers were more likely to believe their code was secure while producing less secure code. This means the human review step -- the last line of defense -- is weakened by AI assistance.

5. **Context is the strongest lever.** Pearce et al. demonstrated that adding a non-vulnerable SQL function to the context (scenario C-2) eliminated all vulnerable suggestions. This suggests that security-aware coding conventions in the existing codebase are the most effective mitigation against AI-generated injection vulnerabilities.
