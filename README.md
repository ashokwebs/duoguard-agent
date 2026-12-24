# 🦊 DuoGuard: Autonomous DevSecOps & AST Taint Analysis Agent for GitLab Duo

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](#)
[![GitLab SAST](https://img.shields.io/badge/gitlab--sast-schema%20v15.0.4-orange.svg)](#)
[![MCP Protocol](https://img.shields.io/badge/MCP-2024--11--05-blueviolet.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Built for the **[GitLab Transcend Hackathon 2026](https://gitlab-transcend.devpost.com/)** — DevSecOps Automation with the GitLab Duo Agent Platform.

DuoGuard transforms static application security testing (SAST) from a noisy, passive warning emitter into an active, autonomous **DevSecOps engineer** inside your GitLab CI/CD pipelines.

By synthesizing **semantic Abstract Syntax Tree (AST) taint tracking** with **reachability verification**, DuoGuard tells sanitized inputs apart from exploitable flows to cut down on false alarms, automatically generates unified diff patches, and publishes compliant GitLab SAST reports for native merge request security dashboards.

---

## ⚡ Architectural Overview

```
                      +-----------------------------+
                      |   GitLab Merge Request      |
                      |   (gl-merge-request / push) |
                      +--------------+--------------+
                                     |
                                     v
   +-----------------------------------------------------------------+
   |                     DuoGuard DevSecOps Core                     |
   |                                                                 |
   |  +------------------------+        +-------------------------+  |
   |  |   AST Taint Visitor    |        |  Reachability Engine    |  |
   |  |  • Sources & Sinks     | -----> |  • Sanitizer Pruning    |  |
   |  |  • Variable Taint Map  |        |  • CVSS 3.1 & Exploit % |  |
   |  +------------------------+        +------------+------------+  |
   |                                                 |               |
   |  +------------------------+                     v               |
   |  |   Remediation Engine   | <-------------------+               |
   |  |  • Unified Diffs       |                                     |
   |  |  • Drop-in Code Fixes  |                                     |
   |  +-----------+------------+                                     |
   +--------------|--------------------------------------------------+
                  |
     +------------+------------+--------------------+
     |                         |                    |
     v                         v                    v
+------------------+  +-------------------+  +-------------------+
| gl-sast-report   |  | Inline MR Reviews |  | GitLab Duo MCP    |
| (Schema v15.0.4) |  | & Suggestions     |  | Tool Server       |
+------------------+  +-------------------+  +-------------------+
```

---

## 🎯 Key Capabilities

1. **Semantic AST Taint Tracking (vs. Naive Regex):**
   - Parses the language Abstract Syntax Tree to trace untrusted inputs through variable reassignments, string interpolations, and function invocations.
   - Accurately identifies when inputs reach dangerous sinks: `os.system`, `subprocess(shell=True)`, `cursor.execute()`, `open()`, and `pickle.loads()`.

2. **Reachability Pruning:**
   - Detects sanitization calls (`shlex.quote()`, `os.path.basename()`, `int()`, parameterized queries `cursor.execute(sql, (param,))`, array execution `subprocess.run(["cmd", arg])`).
   - If input is properly escaped or parameterized, the alert is not reported.

3. **Native GitLab SAST Specification (v15.0.4):**
   - Directly emits `gl-sast-report.json` conforming to GitLab's official schema.
   - Merge requests instantly populate GitLab's native **Security Tab** and **Vulnerability Report** with CVSS scores, line numbers, and CWE identifiers.

4. **GitLab Duo MCP Server (Model Context Protocol):**
   - Standard JSON-RPC stdio interface exposing tools to conversational AI agents:
     - `duoguard_scan_path`: Full project vulnerability audit.
     - `duoguard_verify_reachability`: Real-time semantic AST reachability validation.
     - `duoguard_generate_remediation`: Automated unified diff patch synthesis.
     - `duoguard_apply_patch`: Disk-level auto-repair.

5. **Automated GitLab Duo Code Suggestions:**
   - Outputs GitLab-compatible ````suggestion:-0+N```` blocks (N more lines are replaced) for instant one-click commits inside Merge Request review threads.

### Shell command fixes (Python)

For `os.system(...)` and `subprocess.*(..., shell=True)`, DuoGuard suggests the same call with a list of arguments and no shell:

```python
# before
rc = os.system(f"echo hi {user_input}")
# after
import subprocess
rc = subprocess.run(["echo", "hi", str(user_input)]).returncode
```

- Each inserted value becomes exactly one argument, so it cannot add commands or extra arguments. A value that starts with `-` can still be read as an option by the program, so validate it.
- Pipes, redirects, `&&`, `;`, `$VAR`, wildcards, shell builtins such as `cd`, and commands built somewhere else are **not** rewritten. DuoGuard says why, explains how to fix the call by hand, and leaves the code as it is (`auto_fixable` is `false`).
- Commands are read with POSIX shell rules. Commands written for Windows `cmd.exe` need a manual check.

### Other fixes

DuoGuard only suggests a fix when the code shows that it fits. Otherwise it says why and how to fix the code by hand.

| Finding | Suggested fix | Not rewritten |
| :--- | :--- | :--- |
| SQL query (Python) | Values become bind parameters, with `?` or `%s` for the imported driver | Table and column names, `IN (...)` with an unknown number of values, files that do not import the driver |
| `open()` (Python) | The path is resolved and must be inside the base folder | Paths whose base folder is not visible in the code |
| Archives (Python) | `filter="data"` for `tarfile` | Other or unknown archives (`zipfile` is safe and not reported) |
| Data loading | `yaml.safe_load()` | `pickle`, because old data could not be read any more |
| Secrets | Environment variable (Python and Node.js) | Browser code, config files, Go and Rust |
| Node.js `exec` | `execFile` with a list of arguments | Commands that need a shell, and options that may choose one |
| `eval`, outgoing requests, SQL and paths in JavaScript | None | Always needs a person |

---

## 🚀 Quickstart & Installation

### 1. Clone & Set Up Environment
```bash
git clone https://github.com/ashokwebs/duoguard-agent.git
cd duoguard-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### 2. Run AST Scan on Sample Code
```bash
# Rich Terminal Scorecard
python -m duoguard.cli scan test-fixtures/sample_app

# Official GitLab SAST Artifact
python -m duoguard.cli scan test-fixtures/sample_app --format gitlab-sast -o gl-sast-report.json

# Markdown Summary for MR Discussions
python -m duoguard.cli scan test-fixtures/sample_app --format markdown

# Standalone Interactive HTML Executive Dashboard
python -m duoguard.cli scan test-fixtures/sample_app --format html -o duoguard-report.html

# One-Click CI/CD Configuration Initializer
duoguard init-ci --platform gitlab  # Creates .gitlab-ci.yml
duoguard init-ci --platform github  # Creates .github/workflows/duoguard.yml
```

### 3. Run Test Suite
```bash
pytest -v tests/
```
Output:
```
======================== 285 passed, 3 skipped in 38.59s ========================
```
The 3 skipped tests run the YAML fix and need PyYAML (`pip install pyyaml`). The Node.js tests need `node`.

---

## 🦊 GitLab CI/CD Integration

To enable autonomous security scanning on every merge request, add the following to your `.gitlab-ci.yml`:

```yaml
stages:
  - security

duoguard-ast-sast:
  stage: security
  image: python:3.13-slim
  script:
    - pip install https://github.com/ashokwebs/duoguard-agent/archive/refs/heads/main.tar.gz
    - python -m duoguard.cli scan . --format gitlab-sast -o gl-sast-report.json --post-mr
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json
    expire_in: 1 week
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

---

## 🔌 GitLab Duo MCP Server Setup

Connect DuoGuard to GitLab Duo or any MCP-compatible conversational client:

```json
{
  "mcpServers": {
    "duoguard": {
      "command": "python",
      "args": ["-m", "duoguard.mcp_server"],
      "cwd": "/path/to/duoguard-agent"
    }
  }
}
```

### Supported MCP Tools:
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `duoguard_scan_path` | `path` | Scans directory/file and returns prioritized findings with CVSS. |
| `duoguard_verify_reachability` | `source_code` | Semantic taint reachability verification. |
| `duoguard_generate_remediation` | `file_path`, `line_number`, `cwe`, `code_snippet` | Generates drop-in fix, rationale, and unified diff. |
| `duoguard_apply_patch` | `file_path`, `line_number`, `replacement_code`, `end_line` (optional) | Applies verified remediation to disk. |

---

## 🧪 Sample App Results

DuoGuard was compared with simple pattern matching on the two files in [`test-fixtures/sample_app`](test-fixtures/sample_app/). This is a small sample, so it does not show how DuoGuard performs on real projects.

| Test File | Pattern Matches | Reported by DuoGuard | Result |
| :--- | :--- | :--- | :--- |
| `vulnerable_app.py` | 7 | 7 | All 6 flaws found, one is reported twice |
| `safe_app.py` (sanitized) | 6 | 0 | No false alarms |

---

## 📄 License

Distributed under the [MIT License](LICENSE).
Author: Ashok ([@jackyandr](https://github.com/ashokwebs))
