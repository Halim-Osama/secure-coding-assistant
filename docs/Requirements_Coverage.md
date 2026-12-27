# Requirements Coverage — CSC412 Software Security Project

Traceability from `CSC412-SoftwareSecurity-Project.pdf` to the implementation, report (`Secure_Coding_Assistant_Report.docx`) and presentation (`Secure_Coding_Assistant_Presentation.pptx`).

| PDF requirement | Where covered | Evidence |
| --- | --- | --- |
| Overview: analyse source, detect vulnerabilities, explain risks, recommend fixes | `analyzer/engine.py`, `analyzer/rules.py`, `analyzer/guide.py`, `static/index.html` | Report §1, §2, §4; Deck slides 2, 5, 9 |
| A. Upload source-code file or project | `static/index.html` (single file, multi-file, `.zip`, project folder), `app.py` `/api/upload`, `analyzer/engine.py` `analyze_zip` | Report §3; Deck slide 8; `test_upload_api_reports_real_names`, `test_zip_scan_keeps_member_names` |
| A. Select programming language | `static/index.html` language selector (Python, JavaScript, C/C++) | Report §3; Deck slide 8 |
| A. View vulnerabilities with file name and line number | `app.py` `/api/scan` `filename`, `static/index.html` `currentFile`, finding cards and gutter | Report §3, §4; Deck slides 8, 9; `test_api_preserves_filename` |
| B. On-the-fly detection (bonus) | `static/index.html` 500 ms debounced `/api/scan`, live gutter markers and score | Report §7; Deck slide 8 |
| C. At least 10 vulnerability types (incl. SQLi, XSS, Command Injection, Buffer Overflow, input validation, hardcoded credentials) | `analyzer/rules.py` — 15 rules covering all six named types plus Code Injection, Format String, Path Traversal, SSRF, Insecure Deserialization, Weak Cryptography, Insecure Randomness, TLS Verification Disabled, Debug Mode Enabled | Report §2; Deck slides 6–7; `test_all_rules_demonstrated` |
| D. Name and severity (Critical, High, Medium, Low) | `analyzer/rules.py`, `static/index.html` severity chips, score weights and Low band | Report §2, §4; Deck slides 6–7, 9 |
| D. Affected file and line number | Finding JSON (`file`, `line`) in cards and HTML report | Report §4; Deck slide 9 |
| D. Explanation of vulnerability and why dangerous | `RULES` `why`, `GUIDE` `attack`, finding cards | Report §4; Deck slide 9 |
| D. Recommended secure practice / suggested correction | `RULES` `fix`, `GUIDE` before/after examples, `AUTOFIX` one-click quick fixes (with automatic imports) | Report §4, §5; Deck slides 5, 9 |
| D. Security report summarizing findings | `static/index.html` "Download report" (date, files scanned, score, severity counts, errors, every finding) | Report §4; Deck slide 9 |
| E. Demonstration using vulnerable samples and corrected behaviour | `samples/vulnerable` and `samples/fixed` — 15 matched pairs, one per rule; Vulnerable / Fixed switch | Report §5 and §6; Deck slide 10; `test_vulnerable_is_detected`, `test_fixed_is_clean` |
| Suggested architecture: Developer Interface, Code Analyzer, Vulnerability Database/Rules, Reporting Module | `static/index.html`, `analyzer/engine.py`, `analyzer/rules.py` + `guide.py`, `static/index.html` | Report §1; Deck slide 4 |
| Explain own contribution vs. integrating an existing engine | Original AST/taint + pattern engine; report §6 and deck compare with SonarQube, Semgrep, CodeQL, Snyk Code | Report §6; Deck slides 5, 11 |
| Deliverable: Working Prototype | Flask app + static UI + analyser; `README.md` run instructions | `app.py`, `static/index.html`, `analyzer/` |
| Deliverable: Technical Report | Architecture, design decisions, techniques, supported types, testing results, false positives/negatives, limitations | `docs/Secure_Coding_Assistant_Report.docx` |
| Deliverable: Demonstration with at least 10 vulnerable examples incl. remediation | 15 vulnerable / fixed sample pairs + live editor demo | `samples/`, Report §5–6; Deck slide 10 |
| Deliverable: Short presentation on system and contribution | 11-slide deck | `docs/Secure_Coding_Assistant_Presentation.pptx` |
| Evaluation rubric (100 marks) + discussion of false positives and limitations | Rubric status table; false-positive and false-negative tables; limitations bullets | Report summary table and §5; Deck slide 10 |
| Bonus (up to 10 marks): real-time / on-the-fly detection | Integrated web editor (accepted by brief), 500 ms debounce | Report §7; Deck slide 8 |
| Similar tools: study capabilities and limitations | Comparison table of the four suggested products | Report §6 "Related work"; Deck slide 11 |
| Recommended standards and references | OWASP Top 10:2025, OWASP ASVS, SANS / MITRE CWE Top 25, OWASP Secure Coding Practices (with URLs) | Report References; Deck slides 7, 11 |
| Hint: SecurityKid Labs by Eng. Yosif Qasim | Mentioned as a reference platform of real GitHub advisory cases | Report §6 and References; Deck slide 11 |
| Important: help developer understand and fix, not just detect | Attacker scenario, data-flow trace, explanation, before/after, one-click quick fix | Report §4; Deck slides 5, 9 |

## Verification

    python -m unittest discover tests        # 13 tests, all passing
    venv\Scripts\python app.py               # http://127.0.0.1:5000
