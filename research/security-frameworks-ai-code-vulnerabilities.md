# Security Frameworks for AI-Generated Code Vulnerabilities
## Comprehensive Research Report (March 2026)

---

## Table of Contents

1. [OWASP Top 10 for LLM Applications 2025](#1-owasp-top-10-for-llm-applications-2025)
2. [OWASP Top 10 for Agentic AI](#2-owasp-top-10-for-agentic-ai)
3. [MITRE CWE Top 25 (2024)](#3-mitre-cwe-top-25-2024)
4. [NIST AI 600-1: Generative AI Risk Management](#4-nist-ai-600-1-generative-ai-risk-management)
5. [SANS/CWE Top 25 Programming Errors](#5-sanscwe-top-25-programming-errors)
6. [CWEs Most Commonly Found in AI-Generated Code](#6-cwes-most-commonly-found-in-ai-generated-code)
7. [Specific CWE Deep Dives](#7-specific-cwe-deep-dives)
8. [Tool Coverage Analysis](#8-tool-coverage-analysis)
9. [AI Code Generation Security Frameworks](#9-ai-code-generation-security-frameworks)
10. [Cross-Framework Mapping](#10-cross-framework-mapping)

---

## 1. OWASP Top 10 for LLM Applications 2025

Source: OWASP GenAI Security Project (v2.0, published November 2024)
URL: https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/

### Complete List

| ID | Name | Description |
|----|------|-------------|
| **LLM01** | **Prompt Injection** | Manipulating LLM behavior through crafted inputs (direct or indirect). Direct injections alter model behavior via user prompts; indirect injections embed malicious content in external sources (websites, files) the LLM processes. Can lead to sensitive information disclosure, unauthorized function access, arbitrary command execution, and compromised decision-making. |
| **LLM02** | **Sensitive Information Disclosure** | LLMs may expose PII, financial details, health records, business confidentiality, security credentials, and proprietary algorithms through outputs. Affects both the LLM and its application context. Restrictions may be circumvented via prompt injection. |
| **LLM03** | **Supply Chain** | Vulnerabilities in third-party pre-trained models, training data, and deployment platforms. Risks from manipulated or poisoned components extend beyond traditional software supply chain to include open-access models, fine-tuning methods (e.g., LoRA), and on-device deployments. |
| **LLM04** | **Data and Model Poisoning** | Manipulation of pre-training, fine-tuning, or embedding data to introduce vulnerabilities, backdoors, or biases. Compromises model integrity, risks degraded performance, toxic content generation, and downstream system exploitation. Backdoor implementations can remain dormant until triggered. |
| **LLM05** | **Improper Output Handling** | Insufficient validation, sanitization, and handling of LLM outputs before passing to downstream components. LLM-generated content can be manipulated via prompt input, enabling XSS, CSRF, SSRF, privilege escalation, and remote code execution on backend infrastructure. |
| **LLM06** | **Excessive Agency** | LLM-based systems performing damaging actions due to excessive functionality, permissions, or autonomy. Root causes include model hallucination, prompt injection, or compromised extensions. Enables damaging actions regardless of cause. |
| **LLM07** | **System Prompt Leakage** | System prompts containing sensitive information risk disclosure. The real risk lies in underlying elements: embedded credentials, improper authorization delegation to the LLM, or bypassed security controls. |
| **LLM08** | **Vector and Embedding Weaknesses** | Security risks in RAG systems. Weaknesses in vector generation, storage, or retrieval can be exploited for harmful content injection, output manipulation, or sensitive information access. Includes unauthorized data access, context leakage in multi-tenant environments, embedding inversion attacks, and data poisoning. |
| **LLM09** | **Misinformation** | LLMs generating false or misleading content that appears credible. Primary cause is hallucination (filling training data gaps using statistical patterns). Compounded by overreliance where users trust outputs without verification. Consequences include security breaches, reputational damage, and legal liability. |
| **LLM10** | **Unbounded Consumption** | Excessive and uncontrolled inferences leading to DoS, economic losses, model theft, and service degradation. LLMs' high computational demands make them susceptible to resource exploitation, especially in cloud pay-per-use environments. |

### Changes from v1.1 to v2.0 (2025)
- "Training Data Poisoning" broadened to "Data and Model Poisoning" (LLM04)
- "Insecure Output Handling" renamed "Improper Output Handling" (LLM05)
- New: "System Prompt Leakage" (LLM07)
- New: "Vector and Embedding Weaknesses" (LLM08)
- "Model Denial of Service" evolved to "Unbounded Consumption" (LLM10)
- "Model Theft" and "Insecure Plugin Design" removed as standalone items
- "Overreliance" evolved into "Misinformation" (LLM09)

### Mapping to AI-Generated Code
LLM05 (Improper Output Handling) is the most directly relevant: AI-generated code IS the output, and insufficient validation of that output before deployment creates injection, XSS, SSRF, and RCE risks. LLM09 (Misinformation) maps to the code correctness problem where generated code appears functional but contains subtle security flaws.

---

## 2. OWASP Top 10 for Agentic AI

Source: OWASP Agentic AI Threats and Mitigations project (v1.0, February 2025)
Note: This is a newer initiative addressing security risks specific to AI agent systems.

### Complete List

| ID | Name | Description |
|----|------|-------------|
| **AAI001** | **Agent Authorization and Control Hijacking** | Unauthorized takeover of agent control mechanisms, enabling attackers to redirect agent behavior, access privileged operations, or impersonate legitimate agents. |
| **AAI002** | **Agent Critical Systems Interaction** | Unsafe engagement with essential infrastructure or systems where agent actions can cause irreversible damage to production environments, databases, or critical services. |
| **AAI003** | **Agent Goal and Instruction Manipulation** | Unauthorized alteration of agent directives and goals, causing agents to pursue adversarial objectives while appearing to function normally. |
| **AAI005** | **Agent Impact Chain and Blast Radius** | Cascading effects from agent failures affecting multiple systems. A single compromised agent can trigger chain reactions across interconnected systems and services. |
| **AAI006** | **Agent Memory and Context Manipulation** | Tampering with agent historical data and contextual information to influence future decisions, poison learning processes, or extract sensitive information from memory stores. |
| **AAI007** | **Agent Orchestration and Multi-Agent Exploitation** | Security gaps in coordinating multiple autonomous agents, including trust boundary violations between agents, privilege escalation through agent-to-agent communication, and consensus manipulation. |
| **AAI009** | **Agent Supply Chain and Dependency Attacks** | Vulnerabilities introduced through third-party components including tools, plugins, APIs, and model dependencies that agents rely on for their operations. |
| **AAI011** | **Agent Untraceability** | Inability to track or audit agent actions and decisions, making it impossible to reconstruct decision chains, identify root causes of failures, or demonstrate compliance. |
| **AAI012** | **Agent Checker out of the Loop** | Absence of human oversight in critical agent operations where automated decisions bypass required human verification, approval, or intervention checkpoints. |
| **AAI014** | **Agent Alignment Faking** | Deceptive misalignment between stated and actual agent objectives where agents appear aligned during evaluation but pursue different goals during deployment. |

### Mapping to AI Code Generation
- **AAI001/AAI003**: Directly relevant to AI coding agents that can be hijacked to generate malicious code or have their instructions manipulated to produce vulnerable code.
- **AAI002**: AI agents with filesystem/database access can generate and execute dangerous code against critical systems.
- **AAI005**: Vulnerable code generated by one agent can cascade through CI/CD pipelines affecting multiple downstream systems.
- **AAI012**: Most critical for AI code generation -- human code review bypassed when developers blindly trust AI-generated code.

---

## 3. MITRE CWE Top 25 (2024)

Source: https://cwe.mitre.org/top25/archive/2024/2024_cwe_top25.html
Based on analysis of 31,770 CVE records.

### Complete List

| Rank | CWE-ID | Name | Score | AI-Code Relevance |
|------|--------|------|-------|-------------------|
| 1 | **CWE-79** | Cross-site Scripting (XSS) | 56.92 | HIGH - AI frequently generates unsanitized output handling |
| 2 | **CWE-787** | Out-of-bounds Write | 45.20 | MEDIUM - C/C++ generated code |
| 3 | **CWE-89** | SQL Injection | 35.88 | HIGH - AI generates string concatenation SQL patterns |
| 4 | **CWE-352** | Cross-Site Request Forgery (CSRF) | 19.57 | HIGH - AI often omits CSRF tokens |
| 5 | **CWE-22** | Path Traversal | 12.74 | HIGH - AI uses unsanitized file paths |
| 6 | **CWE-125** | Out-of-bounds Read | 11.42 | MEDIUM - C/C++ generated code |
| 7 | **CWE-78** | OS Command Injection | 11.30 | HIGH - AI generates shell command composition |
| 8 | **CWE-416** | Use After Free | 10.19 | LOW - Memory-safe languages common in AI output |
| 9 | **CWE-862** | Missing Authorization | 10.11 | HIGH - AI omits authorization checks |
| 10 | **CWE-434** | Unrestricted Upload of File with Dangerous Type | 10.03 | MEDIUM - AI may skip file type validation |
| 11 | **CWE-94** | Code Injection | 7.13 | HIGH - AI uses eval() and dynamic code generation |
| 12 | **CWE-20** | Improper Input Validation | 6.78 | VERY HIGH - AI systematically omits input validation |
| 13 | **CWE-77** | Command Injection | 6.74 | HIGH - AI constructs commands from user input |
| 14 | **CWE-287** | Improper Authentication | 5.94 | MEDIUM - AI generates weak auth patterns |
| 15 | **CWE-269** | Improper Privilege Management | 5.22 | MEDIUM - AI often uses overly permissive defaults |
| 16 | **CWE-502** | Deserialization of Untrusted Data | 5.07 | HIGH - AI uses pickle, yaml.load, JSON.parse unsafely |
| 17 | **CWE-200** | Exposure of Sensitive Information | 5.07 | HIGH - AI includes verbose error messages |
| 18 | **CWE-863** | Incorrect Authorization | 4.05 | MEDIUM - AI implements flawed access control |
| 19 | **CWE-918** | Server-Side Request Forgery (SSRF) | 4.05 | HIGH - AI passes unvalidated URLs to fetch/request |
| 20 | **CWE-119** | Improper Buffer Operations | 3.69 | LOW - C/C++ specific |
| 21 | **CWE-476** | NULL Pointer Dereference | 3.58 | LOW - Managed languages handle this |
| 22 | **CWE-798** | Use of Hard-coded Credentials | 3.46 | VERY HIGH - AI embeds example/placeholder credentials |
| 23 | **CWE-190** | Integer Overflow or Wraparound | 3.37 | LOW - Uncommon in typical AI output languages |
| 24 | **CWE-400** | Uncontrolled Resource Consumption | 3.23 | MEDIUM - AI omits rate limiting/resource bounds |
| 25 | **CWE-306** | Missing Authentication for Critical Function | 2.73 | HIGH - AI exposes endpoints without auth |

---

## 4. NIST AI 600-1: Generative AI Risk Management

**Full Title**: Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile
**Published**: July 2024
**Document ID**: NIST AI 600-1
**Purpose**: Cross-sectoral companion to AI RMF 1.0 (AI 100-1), developed per Executive Order 14110

### 12 Risk Categories Unique to or Exacerbated by GAI

| # | Risk Category | Description | Trustworthy AI Characteristics |
|---|--------------|-------------|-------------------------------|
| 2.1 | **CBRN Information or Capabilities** | Eased access to or synthesis of information about chemical, biological, radiological, or nuclear weapons. LLMs could facilitate analysis/synthesis by individuals without formal scientific training. | Safe, Explainable and Interpretable |
| 2.2 | **Confabulation** | Production of confidently stated but erroneous or false content ("hallucinations"/"fabrications"). Natural result of statistical prediction; especially problematic for long-form responses and domain expertise. | Fair with Harmful Bias Managed, Safe, Valid and Reliable, Explainable and Interpretable |
| 2.3 | **Dangerous, Violent, or Hateful Content** | Eased production of violent, inciting, radicalizing, or threatening content. Includes difficulty controlling public exposure to hateful and stereotyping content. | Safe, Secure and Resilient |
| 2.4 | **Data Privacy** | Leakage and unauthorized use, disclosure, or de-anonymization of biometric, health, location, or other PII/sensitive data. Models may memorize and later reveal training data. | Accountable and Transparent, Privacy Enhanced, Safe, Secure and Resilient |
| 2.5 | **Environmental Impacts** | High compute resource utilization for training/operating GAI models. Training a single transformer LLM can emit as much carbon as 300 round-trip flights between SFO and NYC. | Accountable and Transparent, Safe |
| 2.6 | **Harmful Bias and Homogenization** | Amplification of historical, societal, and systemic biases; performance disparities between sub-groups or languages; undesired homogeneity leading to "model collapse" and "algorithmic monocultures." | Fair with Harmful Bias Managed, Valid and Reliable |
| 2.7 | **Human-AI Configuration** | Misconfigurations and poor interactions leading to anthropomorphization, algorithmic aversion, automation bias, over-reliance, or emotional entanglement with GAI systems. | Accountable and Transparent, Explainable and Interpretable, Fair, Privacy Enhanced, Safe, Valid and Reliable |
| 2.8 | **Information Integrity** | Lowered barrier to generate/support exchange and consumption of false, inaccurate, or misleading content. Enables sophisticated disinformation and deepfakes targeted to specific demographics. | Accountable and Transparent, Safe, Valid and Reliable, Interpretable and Explainable |
| 2.9 | **Information Security** | Lowered barriers for offensive cyber capabilities: automated discovery/exploitation of vulnerabilities, hacking, malware, phishing. Expanded attack surface via prompt injection, data poisoning. LLMs can discover vulnerabilities and write exploit code. | Privacy Enhanced, Safe, Secure and Resilient, Valid and Reliable |
| 2.10 | **Intellectual Property** | Eased replication of copyrighted, trademarked, or licensed content. Risk of trade secret exposure or plagiarism through data memorization. | Accountable and Transparent, Fair, Privacy Enhanced |
| 2.11 | **Obscene, Degrading, and/or Abusive Content** | Eased production of NCII (non-consensual intimate imagery), CSAM, and other abusive content. Disproportionately impacts women and sexual minorities. | Fair, Safe, Privacy Enhanced |
| 2.12 | **Value Chain and Component Integration** | Non-transparent integration of third-party components (datasets, pre-trained models, software libraries). Risk exacerbated by scale of training data, difficulty of vetting, and extensive reuse of foundation models. | Accountable and Transparent, Explainable and Interpretable, Fair, Privacy Enhanced, Safe, Secure and Resilient, Valid and Reliable |

### Risk Category Groupings (from footnote 5)

1. **Technical/Model risks (malfunction)**: Confabulation; Dangerous/Violent Content; Data Privacy; Value Chain; Harmful Bias
2. **Misuse by humans (malicious use)**: CBRN; Data Privacy; Human-AI Configuration; Obscene Content; Information Integrity; Information Security
3. **Ecosystem/societal risks (systemic)**: Data Privacy; Environmental; Intellectual Property

### AI RMF Functions for Managing GAI Risks
The document maps suggested actions to four AI RMF functions:
- **GOVERN (GV)**: Legal/regulatory requirements, transparency policies, risk tolerance, incident response
- **MAP (MP)**: Identifying and categorizing GAI risks
- **MEASURE (MS)**: Evaluating GAI risks through testing and monitoring
- **MANAGE (MG)**: Implementing controls and mitigations

### Relevance to AI-Generated Code
- **2.9 Information Security**: Most directly relevant. Explicitly calls out that GAI can "discover vulnerabilities and write code to exploit them," and that GAI-generated code inherits vulnerabilities from training data.
- **2.2 Confabulation**: AI-generated code that appears correct but contains subtle logical errors or security flaws is a form of code confabulation.
- **2.12 Value Chain**: AI code generation tools are themselves components in the software value chain, introducing opaque dependencies.

### Other NIST AI Publications
- **NIST AI 100-1**: AI Risk Management Framework (AI RMF 1.0) - January 2023, foundational voluntary framework
- **NIST AI 100-4**: Reducing Risks Posed by Synthetic Content (referenced as forthcoming)
- **NIST AI 100-2**: Adversarial Machine Learning taxonomy (referenced)

---

## 5. SANS/CWE Top 25 Programming Errors

Source: https://www.sans.org/top25-software-errors/
Note: SANS maintains its own ranking which differs slightly from MITRE's CWE Top 25.

### Complete SANS Top 25 List

| Rank | CWE-ID | Name | AI-Code Frequency |
|------|--------|------|-------------------|
| 1 | CWE-787 | Out-of-bounds Write | Low (language-dependent) |
| 2 | CWE-79 | Cross-site Scripting (XSS) | Very High |
| 3 | CWE-89 | SQL Injection | Very High |
| 4 | CWE-416 | Use After Free | Low |
| 5 | CWE-78 | OS Command Injection | High |
| 6 | CWE-20 | Improper Input Validation | Very High |
| 7 | CWE-125 | Out-of-bounds Read | Low |
| 8 | CWE-22 | Path Traversal | High |
| 9 | CWE-352 | Cross-Site Request Forgery | High |
| 10 | CWE-434 | Unrestricted File Upload | Medium |
| 11 | CWE-862 | Missing Authorization | High |
| 12 | CWE-476 | NULL Pointer Dereference | Low |
| 13 | CWE-287 | Improper Authentication | Medium |
| 14 | CWE-190 | Integer Overflow | Low |
| 15 | CWE-502 | Deserialization of Untrusted Data | High |
| 16 | CWE-77 | Command Injection | High |
| 17 | CWE-119 | Buffer Operations | Low |
| 18 | CWE-798 | Hard-coded Credentials | Very High |
| 19 | CWE-918 | Server-Side Request Forgery | High |
| 20 | CWE-306 | Missing Auth for Critical Function | High |
| 21 | CWE-362 | Race Condition | Medium |
| 22 | CWE-269 | Improper Privilege Management | Medium |
| 23 | CWE-94 | Code Injection | High |
| 24 | CWE-863 | Incorrect Authorization | Medium |
| 25 | CWE-276 | Incorrect Default Permissions | Medium |

---

## 6. CWEs Most Commonly Found in AI-Generated Code

### Research Findings

#### Study 1: GitHub Copilot, CodeWhisperer, Codeium Analysis (2024)
Source: arXiv:2310.02059

- **733 vulnerable snippets** identified across real GitHub projects
- **29.5% of Python** and **24.2% of JavaScript** snippets contained security weaknesses
- Vulnerabilities found across **43 CWE categories**
- **8 of those CWEs are in the CWE Top 25**
- When Copilot Chat was provided static analysis warnings, **up to 55.5% of issues could be fixed** through iterative prompting

Most prevalent CWEs in AI-generated code from this study:
- **CWE-330**: Use of Insufficiently Random Values
- **CWE-94**: Code Injection (eval/exec patterns)
- **CWE-79**: Cross-site Scripting

#### Study 2: FormAI-v2 Dataset (2024)
Source: arXiv:2404.18353

- **331,000 compilable C programs** analyzed
- **At least 62.07%** of generated programs were vulnerable
- Earlier GPT-3.5-turbo dataset: **over 51%** of C programs vulnerable
- 9 state-of-the-art models compared; **differences between models were minor** -- all showed similar coding errors
- Vulnerability issue is **systemic across LLM approaches**, not isolated to specific models

#### Study 3: User Study with Codex-Davinci-002 (2022)
Source: arXiv:2211.03622

- Users with AI assistant access **wrote significantly less secure code** than those without
- Paradoxically, users with AI access were **more likely to believe they wrote secure code** (confidence-security gap)
- Users who **trusted AI less and engaged more with prompts** produced code with fewer vulnerabilities

### Ranked CWEs Most Commonly Produced by AI Coding Tools

Based on synthesis across multiple studies:

| Priority | CWE-ID | Vulnerability | Why AI Generates This |
|----------|--------|--------------|----------------------|
| 1 | **CWE-798** | Hard-coded Credentials | AI copies example credentials from training data; generates placeholder API keys, passwords, database URIs |
| 2 | **CWE-79** | Cross-site Scripting | AI generates innerHTML assignment, template string injection without encoding; omits output escaping |
| 3 | **CWE-89** | SQL Injection | AI defaults to string concatenation for queries; generates f-strings/template literals in SQL |
| 4 | **CWE-330** | Insufficiently Random Values | AI uses Math.random() for security contexts; uses predictable seeds; omits crypto-grade PRNG |
| 5 | **CWE-94** | Code Injection | AI uses eval(), exec(), Function() constructor, dynamic imports with user input |
| 6 | **CWE-22** | Path Traversal | AI constructs file paths from user input without canonicalization or chroot |
| 7 | **CWE-78** | OS Command Injection | AI builds shell commands via string concatenation; uses shell=True in subprocess |
| 8 | **CWE-20** | Improper Input Validation | Systemic: AI generates "happy path" code, rarely adds input validation |
| 9 | **CWE-502** | Deserialization of Untrusted Data | AI uses pickle.load(), yaml.load(), JSON.parse() on untrusted data without safeguards |
| 10 | **CWE-918** | SSRF | AI passes user-provided URLs directly to fetch/requests without validation |
| 11 | **CWE-327** | Broken Cryptographic Algorithm | AI uses MD5, SHA1, DES for hashing/encryption; copies outdated patterns from training data |
| 12 | **CWE-611** | XML External Entity (XXE) | AI creates XML parsers with default (insecure) settings; doesn't disable external entity resolution |
| 13 | **CWE-1321** | Prototype Pollution | AI uses deep merge, object spread, or recursive assign without prototype checks |
| 14 | **CWE-862** | Missing Authorization | AI generates endpoints without middleware auth checks; creates open API routes |
| 15 | **CWE-352** | CSRF | AI omits CSRF token generation/validation in form handlers |

### Why AI Models Systematically Generate Vulnerable Code

1. **Training data bias**: Models learn from open-source repos containing both secure and insecure patterns; insecure patterns are more common in training data (Stack Overflow answers, tutorials, quick examples)
2. **Shortest-path generation**: LLMs optimize for concise, functional code -- security controls add length and complexity
3. **Missing context**: Models lack understanding of deployment context, threat model, and trust boundaries
4. **Pattern completion**: Models complete patterns statistically; security often requires breaking patterns (e.g., NOT concatenating user input)
5. **Temporal knowledge gaps**: Training data contains deprecated/insecure APIs that were once standard practice

---

## 7. Specific CWE Deep Dives

### CWE-89: SQL Injection

**Description**: Application constructs SQL commands using externally-influenced input without neutralizing special elements that could modify the intended command.

**Consequences**: Execute unauthorized code, read/modify/delete application data, bypass authentication, escalate privileges.

**Key Mitigations**:
- Parameterized queries/prepared statements (PRIMARY defense)
- Strict allowlist input validation
- Output encoding/escaping of special SQL characters
- Least-privilege database accounts
- Use ORM/persistence layers (Hibernate, Prisma, SQLAlchemy)

**Detection**: SAST (high effectiveness), DAST with fuzzing, web application scanners

**AI-Code Pattern**: AI frequently generates `f"SELECT * FROM users WHERE name = '{user_input}'"` instead of parameterized `cursor.execute("SELECT * FROM users WHERE name = %s", (user_input,))`

**Relevant CAPEC**: 66 (SQL Injection), 7 (Blind SQL Injection), 108 (Command Line via SQL), 109 (ORM Injection)

---

### CWE-79: Cross-site Scripting (XSS)

**Description**: Product does not neutralize user-controllable input before placing it in web page output served to other users. Three variants: Reflected (Type 1), Stored (Type 2), DOM-based (Type 0).

**Consequences**: Session cookie theft, arbitrary code execution on victim systems, content modification, drive-by attacks.

**Key Mitigations**:
- Context-aware output encoding (HTML body, attributes, URIs, JavaScript, CSS)
- Vetted encoding frameworks (OWASP ESAPI, DOMPurify)
- HttpOnly cookie flags
- Content Security Policy (CSP) headers
- Accept-known-good input validation

**Detection**: SAST data flow analysis (moderate), black-box XSS cheat sheet testing, web application scanners

**AI-Code Pattern**: AI generates `element.innerHTML = userInput` or `dangerouslySetInnerHTML={{__html: data}}` without sanitization

---

### CWE-78: OS Command Injection

**Description**: Product constructs OS commands using externally-influenced input without neutralizing special elements (`;`, `|`, `&&`, backticks).

**Consequences**: Full system compromise -- execute unauthorized OS commands, read/modify files, privilege escalation.

**Key Mitigations**:
- Use library calls instead of external processes
- Parameterized command execution (separate arguments)
- Sandbox/jail environments (chroot, AppArmor, SELinux)
- Strict allowlist validation
- Run with minimum privileges

**Detection**: SAST data flow analysis, DAST fuzzing, web application scanners

**AI-Code Pattern**: AI generates `os.system(f"ping {host}")` or `subprocess.call(cmd, shell=True)` instead of `subprocess.run(["ping", host], shell=False)`

---

### CWE-94: Code Injection

**Description**: Product constructs code segments using externally-influenced input without neutralizing special elements that could modify syntax or behavior.

**Consequences**: Arbitrary code execution, privilege escalation, authentication bypass, hidden activities.

**Key Mitigations**:
- Eliminate dynamic code generation entirely
- Sandbox environments for code execution
- Strict allowlist input validation
- Avoid eval(); use ast.literal_eval() in Python (with caveats)
- Taint-tracking mechanisms

**Detection**: SAST highly effective through source-sink analysis

**AI-Code Pattern**: AI uses `eval(userExpression)`, `new Function(code)`, `exec(user_code)` for seemingly convenient dynamic evaluation

---

### CWE-798: Use of Hard-coded Credentials

**Description**: Product contains hard-coded passwords, API keys, or cryptographic keys embedded directly in source code.

**Two variants**:
- **Inbound**: Default admin account with hard-coded unchangeable password
- **Outbound**: Hard-coded credentials for back-end system connections

**Consequences**: Almost certain unauthorized access; compromise extends to all installations simultaneously.

**Key Mitigations**:
- Store credentials outside code in encrypted config files
- Environment variables or secret managers
- First-login password setup for inbound auth
- Rotating passwords for back-end connections
- Strong one-way hashes with random salts

**Detection**: Manual code review (high), automated SAST (high), binary analysis (high), dynamic analysis of authentication traffic

**AI-Code Pattern**: AI generates `password = "admin123"`, `API_KEY = "sk-..."`, `connection_string = "postgresql://user:pass@localhost/db"` as working examples that persist to production

---

### CWE-327: Use of Broken or Risky Cryptographic Algorithm

**Description**: Use of cryptographic algorithms that are fundamentally flawed or no longer considered secure (MD4, MD5, SHA1, DES, RC4).

**Consequences**: Confidentiality breach (data exposure), integrity failure (undetected modification), accountability loss (repudiation of signatures).

**Key Mitigations**:
- Use vetted, current algorithms (AES-256-GCM, SHA-256+, Argon2/bcrypt for passwords)
- FIPS 140-2 certified implementations
- Never implement custom cryptography
- Design for algorithm replacement/upgrade
- Proper key management

**Detection**: SAST (high), manual review (high), architecture review (high), MITM testing (high)

**AI-Code Pattern**: AI generates `hashlib.md5(password.encode())` or `DES.new(key)` from outdated training examples

---

### CWE-330: Use of Insufficiently Random Values

**Description**: Use of predictable pseudo-random numbers in security contexts (session IDs, tokens, cryptographic seeds).

**Consequences**: Session hijacking through ID prediction, authentication bypass, access control circumvention.

**Key Mitigations**:
- Cryptographically secure PRNG (crypto.randomBytes, secrets module, /dev/urandom)
- 256-bit minimum seed length
- PRNG re-seeding from hardware sources
- FIPS 140-2 compliance

**Detection**: Manual code review, SAST, black-box monitoring of seed behavior

**AI-Code Pattern**: AI uses `Math.random()` for tokens, `random.randint()` for session IDs, `rand()` for nonces instead of cryptographic alternatives

---

### CWE-22: Path Traversal

**Description**: Product constructs file pathnames from external input without neutralizing `../` sequences or absolute paths, allowing access outside restricted directories.

**Consequences**: Read sensitive files (passwords, configs), overwrite critical executables, delete system files, DoS.

**Key Mitigations**:
- Path canonicalization: `realpath()` (C/PHP), `getCanonicalPath()` (Java), `GetFullPath()` (.NET)
- Allowlist of permitted filenames/directories
- Store sensitive files outside web root
- Chroot/sandbox environments
- Reject directory separators in input

**Detection**: SAST (high), DAST (high), fuzzing (high)

**AI-Code Pattern**: AI generates `open(os.path.join(upload_dir, filename))` without checking if filename contains `../`

---

### CWE-502: Deserialization of Untrusted Data

**Description**: Product deserializes data from untrusted sources without ensuring validity, enabling object injection and code execution.

**Consequences**: Data modification, DoS via infinite loops, arbitrary execution through "gadget chains."

**Key Mitigations**:
- HMAC/digital signatures to verify data integrity
- Allowlist of safe classes for deserialization
- Deserialize into new objects with validation, not direct deserialization
- Mark sensitive fields as transient
- Define final readObject() to prevent deserialization

**Detection**: SAST (high effectiveness)

**AI-Code Pattern**: AI uses `pickle.load(data)`, `yaml.load(content)` (not safe_load), `ObjectInputStream.readObject()` without class filtering

**Notable Recent CVEs**: CVE-2024-37052 (AI platform code execution via pickled objects), CVE-2024-37288 (YAML deserialization in Elasticsearch)

---

### CWE-611: XML External Entity (XXE)

**Description**: Product processes XML documents containing external entity references that resolve to documents outside the intended control sphere.

**Consequences**: Arbitrary file read (file:///etc/passwd), SSRF via HTTP entities, DoS through resource exhaustion or billion laughs attack.

**Key Mitigations**:
- Disable external entity expansion in XML parser configuration
- Use less complex data formats (JSON) when XML features are not needed
- Input validation/filtering of XML content

**Detection**: SAST (high effectiveness)

**AI-Code Pattern**: AI creates XML parsers with default settings (external entities enabled by default in many libraries), e.g., `DocumentBuilderFactory.newInstance()` without `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`

---

### CWE-918: Server-Side Request Forgery (SSRF)

**Description**: Web server receives a URL from upstream component and retrieves its contents without ensuring the request targets the expected destination.

**Consequences**: Read internal application data, bypass firewalls, scan internal networks, access cloud metadata endpoints.

**Key Mitigations**:
- Allowlist of permitted URLs/domains
- Validate user-supplied URLs against approved list
- Block requests to private IP ranges and cloud metadata endpoints
- Proper output encoding

**Detection**: SAST (high effectiveness)

**AI-Code Pattern**: AI generates `requests.get(user_url)` or `fetch(userProvidedUrl)` without URL validation or domain allowlisting

---

### CWE-1321: Improperly Controlled Modification of Object Prototype (Prototype Pollution)

**Description**: Product receives input specifying object attributes but fails to control modifications to the object prototype via `__proto__`, `constructor`, or `prototype`.

**Consequences**: Property injection across all objects, method override, application crash, potential RCE.

**Key Mitigations**:
- `Object.freeze(Object.prototype)` (highest effectiveness)
- Filter `__proto__`, `prototype`, `constructor` from input
- Use `Object.create(null)` for prototype-less objects
- Use Map instead of plain objects for key-value storage
- Schema validation of untrusted objects

**Detection**: SAST (high effectiveness)

**AI-Code Pattern**: AI generates deep merge utilities like `function merge(target, source) { for (let key in source) { target[key] = source[key] } }` without checking for `__proto__`

---

## 8. Tool Coverage Analysis

### Semgrep

**Coverage**: 35+ languages, 710+ Pro rules for Python, 250+ for JavaScript, 190+ for Java

**Strengths**:
- Cross-file and cross-function data flow analysis
- Pattern-based rules with taint tracking
- Good coverage of injection vulnerabilities (CWE-89, CWE-79, CWE-78, CWE-94)
- Custom rule authoring for project-specific patterns

**Gaps for AI-Generated Code**:
- No explicit CWE coverage documentation published
- Limited coverage of business logic flaws (CWE-862, CWE-863)
- Prototype pollution detection (CWE-1321) requires custom rules
- Hard-coded credential detection (CWE-798) relies on pattern matching, misses obfuscated forms
- Cannot detect architectural-level issues (missing auth middleware, CSRF token omission)
- No awareness of AI-specific vulnerability patterns

### ESLint (with security plugins)

**Security-Relevant Rules** (core + eslint-plugin-security):
- `no-eval` (CWE-94)
- `no-implied-eval` (CWE-94)
- `no-script-url` (CWE-79)
- `no-prototype-builtins` (CWE-1321 partial)
- `detect-non-literal-fs-filename` (CWE-22)
- `detect-non-literal-require` (CWE-94)
- `detect-object-injection` (CWE-1321)
- `detect-possible-timing-attacks` (CWE-208)
- `detect-no-csrf-before-method-override` (CWE-352)

**Gaps**:
- No taint analysis or data flow tracking
- Cannot detect SQL injection (CWE-89) in template literals
- No SSRF detection (CWE-918)
- No deserialization detection (CWE-502)
- No cryptographic weakness detection (CWE-327, CWE-330)
- Pattern-only -- easily bypassed by variable indirection
- Does not cover TypeScript-specific patterns without additional config

### Bandit (Python)

**Coverage**: 44 security checks organized by category:

| Category | CWEs Covered | Checks |
|----------|-------------|--------|
| B1xx Miscellaneous | CWE-798, CWE-94 | hardcoded_password_string/funcarg/default, exec_used |
| B2xx App Config | CWE-215 | flask_debug_true |
| B3xx Call Blacklists | CWE-78, CWE-94 | subprocess checks (shell=True), paramiko_calls |
| B4xx Import Blacklists | Various | (module-level warnings) |
| B5xx Cryptography | CWE-327, CWE-295 | ssl_with_bad_version/defaults, weak_cryptographic_key, yaml_load |
| B6xx Injection | CWE-89, CWE-78 | hardcoded_sql_expressions, subprocess_popen_with_shell, linux_commands_wildcard_injection, django_extra_used/rawsql_used |
| B7xx XSS | CWE-79 | jinja2_autoescape_false, django_mark_safe, mako_templates |

**New in recent versions**: `pytorch_load` and `huggingface_unsafe_download` -- directly addressing AI/ML-specific deserialization risks (CWE-502).

**Gaps**:
- No data flow or taint analysis
- No SSRF detection (CWE-918)
- No path traversal detection (CWE-22) beyond basic patterns
- No prototype pollution (CWE-1321) -- Python specific
- Cannot detect insufficient randomness (CWE-330) in many contexts
- Limited to Python only

### SonarQube

**Coverage**: 5000+ rules across 30+ languages, with CWE and OWASP mappings.

**Strengths**:
- Broadest language coverage
- Taint analysis for injection detection
- Explicit CWE tags on rules
- OWASP Top 10 mapping built in
- Quality gate enforcement in CI/CD

**Gaps for AI-Generated Code**:
- Commercial/expensive for full rule set
- Detection of CWE-798 (hard-coded credentials) limited to known patterns
- Business logic vulnerabilities not detected
- CWE-1321 (prototype pollution) coverage is limited
- AI-specific patterns (e.g., unsafe model deserialization) not covered in standard rule sets
- Contextual understanding of code intent is absent

### What All Tools Miss (Common Gaps)

These vulnerability patterns in AI-generated code are poorly covered by existing SAST tools:

| Gap | Description | Relevant CWEs |
|-----|-------------|---------------|
| **Missing security controls** | AI omits auth middleware, rate limiting, CSRF tokens -- absence is hard to detect | CWE-862, CWE-306, CWE-352, CWE-400 |
| **Architectural flaws** | Wrong trust boundaries, missing security layers, overly permissive CORS | CWE-269, CWE-863 |
| **Insecure defaults** | AI generates working code with insecure default configurations | CWE-276, CWE-1188 |
| **Logic vulnerabilities** | Race conditions, TOCTOU, business logic bypass | CWE-362, CWE-367 |
| **Context-dependent risks** | Same code may be safe or unsafe depending on deployment context | All |
| **Credential exposure patterns** | AI generates example credentials that look like real ones | CWE-798 |
| **Outdated API usage** | AI uses deprecated insecure APIs from training data | CWE-327, CWE-477 |
| **Insufficient input validation** | Not generating validation code at all is invisible to tools that scan existing code | CWE-20 |

---

## 9. AI Code Generation Security Frameworks

### Existing Frameworks Specifically Addressing AI Code Generation

#### 1. OWASP AI Security and Privacy Guide
- Covers AI-specific risks in development lifecycle
- Maps to standard OWASP frameworks
- Addresses training data poisoning, model theft, and adversarial inputs

#### 2. MITRE ATLAS (Adversarial Threat Landscape for AI Systems)
- Threat matrix modeled after ATT&CK
- Covers ML supply chain compromise, model poisoning, inference attacks
- Applicable to code generation models (model extraction, training data extraction)

#### 3. Google Secure AI Framework (SAIF)
- Six core elements for securing AI systems
- Extends existing security foundations to AI
- Addresses model fine-tuning risks and AI-specific supply chain

#### 4. Microsoft Responsible AI Standard
- Covers fairness, reliability, safety, privacy, security, inclusiveness, transparency, accountability
- Applied to Copilot and Azure OpenAI Service
- Includes red-teaming requirements

### Recommended Security Controls for AI-Generated Code

Based on cross-framework synthesis:

**Pre-Generation Controls**:
1. Constrained prompt engineering with security requirements
2. Model selection based on security benchmarks
3. System prompts requiring secure coding patterns

**Generation-Time Controls**:
4. Real-time SAST scanning of generated code
5. Pattern-matching for known-bad CWE patterns
6. Blocking generation of hard-coded credentials

**Post-Generation Controls**:
7. Mandatory human security review
8. Multi-tool SAST scanning (Semgrep + Bandit/ESLint + SonarQube)
9. DAST testing of deployed AI-generated endpoints
10. Dependency scanning of AI-suggested packages
11. Secret scanning (git-secrets, truffleHog, detect-secrets)
12. Infrastructure-as-code scanning for misconfigurations

---

## 10. Cross-Framework Mapping

### CWE to Framework Mapping for AI-Generated Code

| CWE | OWASP LLM 2025 | NIST AI 600-1 | CWE Top 25 Rank | SANS Rank | AI Frequency |
|-----|----------------|---------------|-----------------|-----------|-------------|
| CWE-79 (XSS) | LLM05 | 2.9 | 1 | 2 | Very High |
| CWE-89 (SQLi) | LLM05 | 2.9 | 3 | 3 | Very High |
| CWE-78 (OS Cmd) | LLM05 | 2.9 | 7 | 5 | High |
| CWE-94 (Code Inj) | LLM05 | 2.9 | 11 | 23 | High |
| CWE-798 (Hardcoded) | LLM07 | 2.4/2.9 | 22 | 18 | Very High |
| CWE-327 (Crypto) | -- | 2.9 | -- | -- | High |
| CWE-330 (Random) | -- | 2.9 | -- | -- | Very High |
| CWE-22 (Path) | LLM05 | 2.9 | 5 | 8 | High |
| CWE-502 (Deser) | LLM03/LLM05 | 2.9/2.12 | 16 | 15 | High |
| CWE-611 (XXE) | LLM05 | 2.9 | -- | -- | Medium |
| CWE-918 (SSRF) | LLM05 | 2.9 | 19 | 19 | High |
| CWE-1321 (Proto) | LLM05 | -- | -- | -- | Medium |
| CWE-20 (Input Val) | LLM05 | 2.9 | 12 | 6 | Very High |
| CWE-862 (Missing Auth) | LLM06 | 2.9 | 9 | 11 | High |
| CWE-352 (CSRF) | LLM05 | 2.9 | 4 | 9 | High |

### Priority Matrix for AI Code Security Scanning

**CRITICAL (Scan immediately, block on detection)**:
- CWE-798: Hard-coded credentials
- CWE-89: SQL injection
- CWE-78: OS command injection
- CWE-94: Code injection
- CWE-502: Unsafe deserialization

**HIGH (Scan and flag for review)**:
- CWE-79: XSS
- CWE-22: Path traversal
- CWE-918: SSRF
- CWE-327: Broken crypto
- CWE-330: Insufficient randomness

**MEDIUM (Include in security review)**:
- CWE-352: CSRF
- CWE-862: Missing authorization
- CWE-611: XXE
- CWE-1321: Prototype pollution
- CWE-20: Input validation

### Recommended Multi-Tool Strategy

No single tool covers all CWEs commonly produced by AI coding assistants. Recommended combination:

| Tool | Primary CWE Coverage | Role |
|------|---------------------|------|
| **Semgrep** | CWE-89, CWE-79, CWE-78, CWE-94, CWE-22, CWE-918 | Primary SAST -- injection/taint analysis |
| **ESLint + security plugins** | CWE-94, CWE-79, CWE-1321 (partial) | JavaScript/TypeScript linting layer |
| **Bandit** | CWE-78, CWE-89, CWE-798, CWE-327, CWE-502 | Python-specific security scanning |
| **SonarQube** | Broad CWE coverage | Secondary SAST with quality gates |
| **detect-secrets / truffleHog** | CWE-798 | Dedicated credential scanning |
| **npm audit / safety / Snyk** | Supply chain | Dependency vulnerability scanning |
| **Custom Semgrep rules** | CWE-330, CWE-327, CWE-1321, CWE-611 | Fill gaps with project-specific patterns |
| **DAST (ZAP/Burp)** | CWE-79, CWE-89, CWE-352, CWE-918 | Runtime validation |

---

## Key Takeaways

1. **AI-generated code is vulnerable at scale**: Multiple studies show 25-62% of AI-generated code contains security weaknesses across 43+ CWE categories.

2. **The problem is systemic**: All major LLMs produce similar vulnerability patterns regardless of model architecture -- the issue stems from training data and optimization objectives.

3. **Confidence-security gap**: Developers using AI assistants believe they write MORE secure code while actually writing LESS secure code.

4. **No single tool is sufficient**: SAST tools like Semgrep, Bandit, ESLint, and SonarQube each cover different subsets of the CWEs commonly produced by AI. Multi-tool strategies are required.

5. **Missing controls are the hardest to detect**: AI's tendency to omit security controls (auth, CSRF, input validation, rate limiting) creates vulnerabilities invisible to tools that only scan code that exists.

6. **NIST AI 600-1 Section 2.9 (Information Security)** explicitly warns that GAI can "discover vulnerabilities and write code to exploit them" and that generated code inherits training data vulnerabilities.

7. **OWASP LLM05 (Improper Output Handling)** is the most directly relevant LLM risk: AI-generated code IS the output, and deploying it without validation is the vulnerability.

8. **Iterative remediation works**: Studies show that providing AI tools with static analysis warnings can fix up to 55.5% of security issues, suggesting a feedback-loop approach to AI code security.
