# TraceLens AI

[![Python 3.11](https://img.shields.io/badge/python-3.11.9-blue.svg)](https://www.python.org/downloads/release/python-3119/)
[![Tests](https://img.shields.io/badge/tests-285%20passed%20%7C%201%20skipped-success.svg)](./tests)
[![Zero-Dependency Core](https://img.shields.io/badge/core-zero--dependency-brightgreen.svg)](#technologies-used)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Google GenAI](https://img.shields.io/badge/Google%20GenAI-SDK%20v2.33-orange.svg)](https://github.com/googleapis/python-genai)

**TraceLens AI** is an advanced software defect investigation and student debugging platform. It pairs deterministic static analysis, multi-file AST inspection, secret scanning, circular dependency tracking, interactive 3-tier student pedagogy, side-by-side smart fix preview with rollback, and containerized test verification with a modern, dark-themed web developer dashboard.

---

## Table of Contents

- [Overview & Architecture](#overview--architecture)
- [Key Features](#key-features)
- [Web Dashboard UI & Visual Layout](#web-dashboard-ui--visual-layout)
- [Security & Sandboxing Model](#security--sandboxing-model)
- [Technologies Used](#technologies-used)
- [Prerequisites & Installation](#prerequisites--installation)
- [Running the Application](#running-the-application)
- [Uploading & Analyzing a Project](#uploading--analyzing-a-project)
- [CLI Usage Guide](#cli-usage-guide)
- [Testing & Verification](#testing--verification)
- [Project Structure](#project-structure)
- [Security Limitations & Safe Usage Instructions](#security-limitations--safe-usage-instructions)
- [License](#license)

---

## Overview & Architecture

TraceLens AI is engineered to bridge the gap between error reporting and genuine comprehension. Rather than simply regurgitating stack traces or executing untrusted student code on host systems, TraceLens AI operates through a defense-in-depth, 6-stage pipeline:

```text
 ┌────────────────────────────────────────────────────────────────────────┐
 │                      TraceLens AI Platform                             │
 └────────────────────────────────────┬───────────────────────────────────┘
                                      │
   1. Ingestion & Security Guard      ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ • Safe ZIP Extraction: Zip Slip & decompression bomb guards         │
   │ • High-Precision Secret Scanner: Detects & masks API tokens         │
   │ • Ephemeral Session Isolation: Cryptographic CSRF & project tokens   │
   └──────────────────────────────────┬───────────────────────────────────┘
                                      │
   2. Deterministic Static Engine     ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ • Traceback Parser & Secure Context Extractor (Line windows)        │
   │ • Multi-File AST Inspection: identical compares, bare excepts,       │
   │   unused imports, and missing return paths                           │
   │ • Dependency Graph Resolver: Circular import detection              │
   └──────────────────────────────────┬───────────────────────────────────┘
                                      │
   3. Student Pedagogy & Smart Fixes  ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ • 3-Tier Explanations: Beginner, Intermediate, Advanced layers       │
   │ • 6 Pedagogy Pillars: Concept, Cause, Effect, Code, Prevention, Rule │
   │ • Smart Fix Preview: Unified side-by-side diffs & risk analysis      │
   │ • Safe Atomic Patching: Stale-file verification & 1-click rollback  │
   └──────────────────────────────────┬───────────────────────────────────┘
                                      │
   4. Containerized Verification      ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ • Baseline vs Postfix test comparison                                │
   │ • Disposable Containers: Docker / Podman with --cap-drop=ALL,        │
   │   --read-only, --network=none, and memory/CPU limits                 │
   │ • Strict Rejection of unisolated host execution                      │
   └──────────────────────────────────┬───────────────────────────────────┘
                                      │
   5. Interactive Web Dashboard       ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ • Real-time REST API & Dark Developer Dashboard                     │
   │ • Zero external CDN or npm runtime dependencies                     │
   │ • Strict CSP, XSS prevention, and path-traversal safeguards          │
   └──────────────────────────────────────────────────────────────────────┘
```

---

## Key Features

### 1. Deterministic Defect & Traceback Analysis
- **Parser Engine**: Deterministically extracts exception types, custom error classes, chained exceptions, and call frames without evaluating code.
- **Context Extractor**: Safely extracts customizable windows of source code around crash locations with target-line markers (`>`) while enforcing a strict project-root boundary.
- **Optional Gemini AI Integration**: Seamlessly augments static diagnostics with root-cause explanations and remediation confidence scores when Google Gemini API credentials are provided.

### 2. High-Precision Secret Scanning & Redaction
- **Rule Set**: Scans project files for AWS keys, GitHub tokens (classic & fine-grained), Slack tokens, OpenAI keys, Google Gemini keys, private keys (PEM), and generic credentials.
- **Student False-Positive Filters**: Automatically ignores educational placeholders (e.g., `your_api_key_here`, `TODO`, `CHANGEME`).
- **Safe Redaction**: Automatically masks detected credentials in logs, AI prompts, and diagnostic outputs.

### 3. Multi-File Static AST Analysis & Circular Imports
- **Multi-File AST Scanner**: Analyzes all Python files across uploaded projects for:
  - `identical-comparison`: Redundant or suspicious `x == x` comparisons.
  - `unused-import`: Superfluous imports (distinguishing module side-effects and re-exports).
  - `bare-except`: Dangerous blanket `except:` clauses that catch system exits.
  - `missing-return`: Inconsistent return paths in functions and methods.
- **Dependency Graph & Circular Imports**: Maps imports across modules, resolving relative imports and detecting dependency cycles (e.g., `A -> B -> C -> A`).

### 4. Interactive Student Learning Mode
- **Three Pedagogy Levels**:
  - **Beginner**: Accessible analogies, fundamental programming concepts, and jargon-free explanations.
  - **Intermediate**: Detailed mechanics of Python runtime behavior, data flow, and standard idioms.
  - **Advanced**: CPython internals, bytecode details, memory management, and enterprise architectural best practices.
- **Six Pedagogical Sections**:
  1. *What it means*
  2. *Why it happens*
  3. *How it affects the program*
  4. *Safe example (Before & After)*
  5. *How to prevent it*
  6. *Learning takeaway*
- **Interactive Python Glossary**: Built-in, searchable dictionary of 14 glossary entries and clickable concept chips.

### 5. Smart Fix Preview, Risk Assessment & Rollback
- **Side-by-Side Unified Diffs**: Displays exact additions (green) and removals (red) before changes are applied.
- **Automated vs Manual Review Flags**: Strictly marks complex changes (such as custom `__eq__` comparisons or import side-effects) as requiring manual developer review.
- **Safe Atomic Application**: Validates file hashes (SHA-256) prior to patching to prevent stale overwrites.
- **One-Click Instant Rollback**: Backs up original file contents and restores them instantly on command or if verification fails.

### 6. Isolated Fix Verification Engine
- **Test Comparison**: Compares baseline test runs against post-fix test runs, categorizing results into fixed tests, persistent failures, newly introduced regressions, and skipped tests.
- **Container Sandboxing**: Uses disposable Docker or Podman containers with:
  - Dropped privileges (`--cap-drop=ALL`, `--security-opt=no-new-privileges`)
  - Network isolation (`--network=none`)
  - Read-only project mounting (`--read-only` with isolated tempfs)
  - Process limits (`--pids-limit=100`, `--memory=512m`, `--cpus=1.0`)
- **Strict Insecurity Rejection**: Automatically refuses to execute student test code on the host if container isolation is unavailable.

---

## Web Dashboard UI & Visual Layout

The TraceLens AI web interface is a responsive, dark-themed developer dashboard requiring zero external build tools.

### Main Dashboard Layout
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│  🔍 TraceLens AI   [Project: student_algo.zip]   [Status: Ready]   [Upload ZIP]  [X]   │
├──────────────────┬─────────────────────────────────────────────────────────────────────┤
│ 📁 Project Files │  📊 Summary: 4 Issues  •  0 Secrets  •  3 Modules  •  1 Cycle       │
│                  ├─────────────────────────────────────────────────────────────────────┤
│  ▼ src/          │  Filters: [ All Severities ] [ Errors Only ] [ Warnings Only ]         │
│    ▶ models/     ├─────────────────────────────────────────────────────────────────────┤
│    📄 app.py     │  File         Line   Severity   Rule                 Action         │
│    📄 utils.py   │  app.py       42     ERROR      bare-except          [Inspect]      │
│  ▼ tests/        │  utils.py     15     WARNING    identical-comparison [Inspect]      │
│    📄 test_app.py│  app.py       8      WARNING    unused-import        [Inspect]      │
│                  │  models.py    78     ERROR      missing-return       [Inspect]      │
└──────────────────┴─────────────────────────────────────────────────────────────────────┘
```

### Student Learning Mode & Fix Preview Panel
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│  Issue Detail: bare-except in app.py:42                                               │
├────────────────────────────────────────────────────────────────────────────────────────┤
│  Learning Level:  [ Beginner ]  [ Intermediate ]  [ Advanced ]                         │
├────────────────────────────────────────────────────────────────────────────────────────┤
│  📖 What it means:                                                                     │
│  A bare 'except:' catches all exceptions, including SystemExit and KeyboardInterrupt. │
│                                                                                        │
│  💡 Key Concepts: [ Exception Handling ] [ Stack Unwinding ] [ Defensive Coding ]     │
│                                                                                        │
│  ⚠️ How to prevent it: Specify exact exception classes (e.g., 'except ValueError:').  │
├────────────────────────────────────────────────────────────────────────────────────────┤
│  Suggested Fix Preview:                                                                │
│  [-] 42 | except:                                                                      │
│  [+] 42 | except Exception as exc:                                                     │
│                                                                                        │
│  Risk Level: Low  •  Automatic Fix Available                                           │
│  [ Review & Apply Safe Fix ]  [ Verify in Sandbox ]  [ Rollback to Backup ]            │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Security & Sandboxing Model

TraceLens AI implements strict defense-in-depth security controls across every layer:

| Security Domain | Defense Mechanism | Enforcement Point |
|---|---|---|
| **Archive Ingestion** | Enforces streaming archive limits (max 10 MB compressed ZIP, max 25 MB extracted total, max 5 MB per file, max 200 entries), Zip Slip defense, and decompression bomb prevention. | `backend/archive_extractor.py` |
| **Path Traversal Jail** | File access is resolved against project root using strict canonicalization. Rejects any attempt to read outside the session directory. | `backend/session_manager.py` |
| **Session Isolation** | Cryptographically random, unpredictable 128-bit hex session tokens with per-session CSRF tokens. | `backend/session_manager.py` |
| **Network & Binding** | HTTP server strictly binds to loopback (`127.0.0.1`). Binding to `0.0.0.0` is forbidden. | `backend/server.py` |
| **HTTP Security Headers** | All responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict `Content-Security-Policy`. | `backend/server.py` |
| **XSS Prevention** | Frontend rendering uses purely DOM-based text injection (`textContent`, `createElement`). Zero `innerHTML` usage. | `frontend/js/app.js` |
| **Concurrency Guard** | Mutex locks on per-session fix operations prevent race conditions and conflicting concurrent patches. | `backend/session_manager.py` |
| **Container Sandboxing** | Student code verification is run with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=none`, and `--read-only`. | `backend/sandbox_runner.py` |
| **Host Protection** | Web server refuses unisolated host test execution (`refused_insecure_environment`). Host Docker sockets are blocked from mounting. | `backend/api_handler.py` |

---

## Technologies Used

- **Python 3.11+ Standard Library**:
  - Core Static Analysis: `ast`, `token`, `tokenize`
  - Web Server & REST API: `http.server`, `urllib.parse`, `json`
  - Concurrency & Process Control: `threading`, `subprocess`, `signal`
  - File System & Security: `pathlib`, `tempfile`, `zipfile`, `hashlib`, `secrets`
  - Diffs & Comparison: `difflib`
  - *(Zero third-party packages required for core analysis, server, or dashboard)*
- **Frontend**:
  - Modern HTML5 semantic layout
  - Pure CSS3 styling with custom variables, responsive grid, and dark developer theme
  - Vanilla JavaScript (ES6+) with zero npm/webpack dependencies
- **Sandboxing**:
  - Docker / Podman container runtime for disposable test verification
- **Optional Extensions**:
  - `google-genai>=2.33.0` & `pydantic>=2.0.0` (for optional Google Gemini AI traceback reasoning)

---

## Prerequisites & Installation

### Prerequisites
- **Operating System**: Windows 10/11, Linux, or macOS
- **Python**: Version **3.11+**
- *(Optional)* **Docker** or **Podman** (required only for Fix Verification in isolated containers)

### Installation Steps

1. **Clone the Repository**:
   ```powershell
   git clone https://github.com/Hrushikesh2105/TraceLens-AI.git
   cd TraceLens-AI
   ```

2. **Create and Activate Virtual Environment**:
   - **PowerShell (Windows)**:
     ```powershell
     py -3.11 -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - **Bash (Linux/macOS)**:
     ```bash
     python3.11 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install Dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
   *(Note: The core analysis engine and web dashboard operate with zero external dependencies. The requirements file only installs optional Gemini SDK tools.)*

---

## Running the Application

### 1. Launch the Web Dashboard

Start the local development server (binds strictly to `127.0.0.1:8000` by default):

```powershell
.\.venv\Scripts\python.exe -m backend.server
```

Open your browser at:
```text
http://127.0.0.1:8000
```

### 2. Optional: Configure Gemini AI for Traceback Reasoning

To enable Gemini-powered root-cause reasoning in the CLI or traceback engine:
```powershell
$env:GEMINI_API_KEY = "your-api-key-here"
```

---

## Uploading & Analyzing a Project

1. **Package your Python project**:
   Compress your Python project into a standard `.zip` file (up to 10 MB compressed / 25 MB extracted).
2. **Upload to Dashboard**:
   Click **"Upload ZIP"** in the top navigation bar or drag and drop your `.zip` file onto the dashboard.
3. **Automated Scanning**:
   TraceLens AI automatically:
   - Validates archive structure and prevents Zip Slip exploits.
   - Scans files for exposed API keys and passwords.
   - Performs multi-file AST inspection for code smells and defects.
   - Maps module import relationships and flags circular imports.
4. **Explore Findings**:
   - Use the **File Tree** to navigate project files.
   - Filter findings by severity (**All Severities**, **Errors Only**, **Warnings Only**), rule type, or file.
   - Select an issue to inspect its location, line number, and code context.
5. **Interactive Learning Mode**:
   - Switch between **Beginner**, **Intermediate**, and **Advanced** tabs to understand the defect.
   - Browse key concept chips or search the built-in **Python Glossary**.
6. **Smart Fix & Verification**:
   - Review the proposed before-and-after unified diff.
   - Click **"Review & Apply Safe Fix"** to preview and safely patch the source file.
   - If Docker or Podman is installed, click **"Verify in Sandbox"** to confirm existing test suites pass.
   - Click **"Rollback to Backup"** (or use the applied-fixes rollback bar) to restore the original code state.

---

## CLI Usage Guide

TraceLens AI also includes a deterministic command-line interface for analyzing crash tracebacks:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format text
```

### CLI Arguments

| Flag | Long Flag | Description | Default |
|---|---|---|---|
| `-f` | `--file` | Path to text file containing traceback. | `None` (reads stdin) |
| `-r` | `--root` | Project root directory for context extraction. | `.` |
| | `--format` | Output format: `text` or `json`. | `text` |
| `-w` | `--window-size` | Number of context lines before/after crash. | `5` |
| `-m` | `--model` | Gemini model name override. | `gemini-3.8-flash` |
| | `--demo` | Run in demonstration mode with mock AI (offline). | `False` |

---

## Testing & Verification

TraceLens AI maintains an exhaustive regression test suite covering all modules, security restrictions, and integration workflows.

### Running All Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### Test Suite Breakdown

| Module | Test Coverage Area | Test Count | Status |
|---|---|:---:|:---:|
| `test_analyzer.py` | Traceback parsing, chained exceptions, custom error types | 16 | 16 Passed |
| `test_context_extractor.py` | Path traversal protection, sensitive file blocking, context windows | 25 | 24 Passed, 1 Skipped* |
| `test_investigator.py` | Traceback and source context correlation, synthetic frames | 12 | 12 Passed |
| `test_ai_analyzer.py` | Gemini API mocking, schema validation, prompt injection defense | 20 | 20 Passed |
| `test_main.py` | Diagnostic pipeline orchestration, secret leakage, partial degradation | 11 | 11 Passed |
| `test_cli.py` | CLI flags, standard input piping, JSON formatting, exit codes | 15 | 15 Passed |
| `test_sample_bugs.py` | End-to-end verification of 5 demonstration defect categories | 6 | 6 Passed |
| `test_archive_extractor.py` | ZIP validation, Zip Slip prevention, bomb detection, size limits | 22 | 22 Passed |
| `test_secret_scanner.py` | High-precision credential patterns, placeholder filters, redaction | 14 | 14 Passed |
| `test_project_analyzer.py` | Multi-file AST checks, circular imports, graph building | 21 | 21 Passed |
| `test_pedagogy_engine.py` | 3-tier learning explanations, 6 sections, glossary lookups | 23 | 23 Passed |
| `test_fix_preview.py` | Unified diffs, atomic file writes, hash verification, rollback | 18 | 18 Passed |
| `test_sandbox_runner.py` | Container privilege dropping, timeout killing, output limits | 29 | 29 Passed |
| `test_web_api.py` | REST endpoints, session isolation, CSRF validation, HTTP headers | 23 | 23 Passed |
| `test_frontend.py` | Static asset serving, zero-innerHTML XSS audit, HTML elements | 8 | 8 Passed |
| `test_learning_mode_and_fixes.py` | Interactive pedagogy tabs, fix preview flows, concurrency lock | 11 | 11 Passed |
| `test_full_integration_e2e.py` | End-to-end upload -> scan -> pedagogy -> fix -> verify -> delete | 12 | 12 Passed |
| **Total** | **Comprehensive Platform Test Suite** | **286** | **285 Passed, 1 Skipped, 0 Failures, 0 Errors** |

*\* The single skipped test (`test_symlink_escape_outside_root`) verifies symlink traversal defense; Windows environments skip this test when run without administrative privileges or Developer Mode.*

---

## Project Structure

```text
TraceLensAI/
├── backend/
│   ├── __init__.py               # Package exports and server initialization
│   ├── ai_analyzer.py            # Optional Google Gemini AI root-cause reasoning
│   ├── analyzer.py               # Deterministic traceback parsing engine
│   ├── api_handler.py            # REST JSON API route handler and request dispatcher
│   ├── archive_extractor.py      # Safe ZIP extraction with traversal and bomb protection
│   ├── cli.py                    # Command-line interface (text and JSON outputs)
│   ├── context_extractor.py      # Secure source-code context extractor with boundary checks
│   ├── fix_preview.py            # Diff generation, risk evaluation, and atomic rollback
│   ├── investigator.py           # Coordinates traceback analysis and context retrieval
│   ├── main.py                   # Central diagnostic pipeline orchestrator
│   ├── pedagogy_engine.py        # 3-tier student explanation engine and glossary
│   ├── project_analyzer.py       # Multi-file AST defect scanner and dependency graph
│   ├── sandbox_runner.py         # Containerized test execution and fix verification
│   ├── secret_scanner.py         # High-precision API key scanner and source redactor
│   ├── server.py                 # Loopback HTTP web server with security headers
│   └── session_manager.py        # Session lifecycle, CSRF tokens, and workspace isolation
├── frontend/
│   ├── index.html                # Single-page application HTML5 layout
│   ├── css/
│   │   └── style.css             # Dark developer theme styling and responsive layout
│   └── js/
│       └── app.js                # State management, API integration, and DOM rendering
├── sample_bugs/                  # Library of 5 reproducible bug cases and tracebacks
├── tests/                        # 17 test modules covering all 6 development stages
├── .gitignore                    # Git exclusion rules for environments, uploads, and secrets
├── LICENSE                       # MIT License
├── README.md                     # Complete platform documentation
└── requirements.txt              # Optional project dependencies
```

---

## Security Limitations & Safe Usage Instructions

1. **Host Execution Prevention**: TraceLens AI will **never** execute uploaded student test code directly on your host operating system during fix verification. If Docker or Podman is not detected, verification is refused with an explanatory message.
2. **Local Loopback Only**: The web server is hardcoded to listen exclusively on `127.0.0.1`. Do not expose the server to untrusted external networks or bind to `0.0.0.0`.
3. **Static Analysis Scope**: AST analysis evaluates static syntax structure. It does not inspect dynamic runtime variable values or active memory states.
4. **Credential Safety**: Always review flagged secrets before sharing or committing source files. While TraceLens AI masks detected secrets in outputs, student code should never contain plaintext production credentials.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
