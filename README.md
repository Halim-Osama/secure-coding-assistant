# Secure Coding Assistant

A local, browser-based static analysis tool for **Python, JavaScript, and C/C++**. Paste code or upload a project to detect **15 vulnerability types**, understand the risk and attack scenario, and apply a one-line secure fix.

Everything runs locally: uploaded code is read, never executed, and the Flask server binds to `127.0.0.1` only.

## Features

- **Live scanning** — findings appear 500 ms after you stop typing, with line markers in the editor gutter.
- **Actionable findings** — each result includes severity, CWE, OWASP category, why it is dangerous, a pentester view, a Python data-flow trace, a before/after example, and a suggested fix.
- **One-click quick fixes** — safe single-line rewrites for common issues (e.g. `hashlib.md5` → `hashlib.sha256`, `eval` → `ast.literal_eval`, `innerHTML` → `textContent`).
- **Security score & grade** — weighted score out of 100 with A–F grade and severity filters.
- **Flexible input** — type in the editor, upload single files, a `.zip`, or an entire project folder; original file names and line numbers are preserved.
- **Demo samples** — 15 paired Vulnerable / Fixed examples to explore every rule.
- **Downloadable report** — standalone HTML report with findings, code snippets, score, and scan errors.

## Quick start

Requires **Python 3.9+**. Only dependency is Flask (`requirements.txt`).

**Windows (PowerShell):**

```powershell
py -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
venv\Scripts\python app.py
```

**macOS / Linux:**

```bash
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python app.py
```

Then open **http://127.0.0.1:5000**.

## Demo walkthrough

1. Choose any of the 15 samples from the **Demo sample** menu and inspect the finding in `samples/vulnerable`.
2. Switch to **Fixed** to see the corrected file scan clean.
3. Upload a single source file and confirm its real file name and line number in the results and downloaded report.
4. Type code in the editor to see real-time detection (500 ms debounce).
5. Apply a **quick fix**, upload `vuln-test-project.zip`, and download the HTML report.

## Supported vulnerabilities

| Rule | Vulnerability | Severity | CWE | OWASP |
| --- | --- | --- | --- | --- |
| `SQLI` | SQL Injection | Critical | CWE-89 | A05 Injection |
| `XSS` | Cross-Site Scripting | High | CWE-79 | A05 Injection |
| `CMDI` | OS Command Injection | Critical | CWE-78 | A05 Injection |
| `CODEI` | Code Injection | Critical | CWE-94 | A05 Injection |
| `BOF` | Buffer Overflow | Critical | CWE-120 | Memory safety |
| `FMT` | Format String | High | CWE-134 | A05 Injection |
| `SECRET` | Hardcoded Credential | High | CWE-798 | A07 Authentication Failures |
| `PATH` | Path Traversal | High | CWE-22 | A01 Broken Access Control |
| `SSRF` | Server-Side Request Forgery | High | CWE-918 | A01 Broken Access Control |
| `DESER` | Insecure Deserialization | Critical | CWE-502 | A08 Integrity Failures |
| `HASH` | Weak Cryptography | Medium | CWE-327 | A04 Cryptographic Failures |
| `RAND` | Insecure Randomness | Low | CWE-338 | A04 Cryptographic Failures |
| `TLS` | TLS Verification Disabled | High | CWE-295 | A04 Cryptographic Failures |
| `DEBUG` | Debug Mode Enabled | Medium | CWE-489 | A02 Security Misconfiguration |
| `INPUT` | Improper Input Validation | Medium | CWE-20 | A05 Injection |

### Supported languages

| Language | Extensions | Analysis |
| --- | --- | --- |
| Python | `.py` | `ast` parsing + taint tracking and data-flow traces |
| JavaScript / TypeScript | `.js`, `.jsx`, `.ts` | Pattern rules (comment-aware) |
| C / C++ | `.c`, `.h`, `.cpp`, `.cc`, `.hpp` | Pattern rules (comment-aware) |

Zip uploads are scanned in memory, skipping `node_modules`, `venv`, `.venv`, `.git`, `__pycache__`, and `site-packages` (limits: 200 files, 1 MB per file; 5 MB max HTTP upload).

## HTTP API

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/samples` | `GET` | Returns the 15 vulnerable/fixed sample pairs |
| `/api/scan` | `POST` | Scans `{ code, language, filename? }` JSON and returns findings |
| `/api/upload` | `POST` | Scans multipart `files` (source files or `.zip`) |

## Project structure

```text
.
├── app.py                     # Flask app and HTTP endpoints
├── analyzer/
│   ├── engine.py              # AST scanner, taint tracking, pattern rules, autofix, zip handling
│   ├── rules.py               # 15-rule vulnerability knowledge base
│   └── guide.py               # Attack scenarios and before/after examples
├── static/index.html          # Single-page UI, editor, score, and report export
├── samples/{vulnerable,fixed}/# 15 paired demo files
├── tests/test_samples.py      # Unit and API tests
├── docs/                      # Report, presentation, and project brief
└── vuln-test-project/         # Sample multi-language project for upload demos
```

## Tests

```bash
python -m unittest discover tests
```

The 13 tests cover all 15 rules, vulnerable/fixed sample pairs, autofix, taint traces, zip scanning, skipped third-party folders, and API responses.

## Documentation

- Technical report: `docs/Secure_Coding_Assistant_Report.docx`
- Presentation: `docs/Secure_Coding_Assistant_Presentation.pptx`
- Project brief: `docs/CSC412-SoftwareSecurity-Project.pdf`
- Requirements coverage: `docs/Requirements_Coverage.md`
