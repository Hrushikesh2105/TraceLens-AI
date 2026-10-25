# TraceLens AI

[![Python 3.11](https://img.shields.io/badge/python-3.11.9-blue.svg)](https://www.python.org/downloads/release/python-3119/)
[![Tests](https://img.shields.io/badge/tests-104%20passed%20%7C%201%20skipped-success.svg)](./tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Google GenAI](https://img.shields.io/badge/Google%20GenAI-SDK%20v2.33-orange.svg)](https://github.com/googleapis/python-genai)

**TraceLens AI** is a professional software bug investigation assistant. It combines deterministic static traceback parsing and secure source-code context extraction with Google Gemini AI reasoning to automate root cause analysis (RCA), pinpoint defective code, and recommend context-aware remediations.

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Architecture & Workflow](#architecture--workflow)
- [Key Features](#key-features)
- [Security & Sandboxing Model](#security--sandboxing-model)
- [Prerequisites & Installation](#prerequisites--installation)
- [Gemini API Configuration](#gemini-api-configuration)
- [CLI Usage Guide](#cli-usage-guide)
- [Demonstration Bugs Library](#demonstration-bugs-library)
- [Testing & Verification](#testing--verification)
- [Project Structure](#project-structure)
- [Limitations & Future Roadmap](#limitations--future-roadmap)

---

## Problem Statement

When production applications or test suites crash, software engineers spend significant time:
1. Manually parsing multi-frame stack traces across application layers.
2. Navigating to the exact lines and extracting surrounding source context.
3. Formulating hypotheses regarding root causes and edge cases.
4. Triaging issues in insecure environments where running unfamiliar or broken code poses security risks.

**TraceLens AI** bridges this gap by automatically performing static traceback correlation and secure source context extraction without executing any application code, followed by structured AI analysis powered by Google Gemini. If Gemini API credentials are not provided or unavailable, TraceLens AI gracefully degrades to an offline static investigation tool.

---

## Architecture & Workflow

TraceLens AI follows a modular, multi-tier pipeline designed for separation of concerns and defense-in-depth:

```text
               +----------------------------------+
               | Python Traceback (File or Stdin) |
               +-----------------+----------------+
                                 |
                                 v
                 [ backend/analyzer.py ]
       - Extracts Exception Type, Message, Frames
       - Validates built-in and custom exceptions
       - Deterministic regex & grammar parsing (No exec)
                                 |
                                 v
               [ backend/context_extractor.py ]
       - Enforces project root boundary (Path Traversal Guard)
       - Excludes sensitive files (.env, keys, credentials)
       - Reads line window safely (No import / No exec)
                                 |
                                 v
                 [ backend/investigator.py ]
       - Correlates parsed frames with source context
       - Produces structured static investigation report
                                 |
                                 v
                 [ backend/ai_analyzer.py ]
       - Formulates structured prompt with frames & context
       - Calls Google Gemini API via official `google-genai` SDK
       - Enforces Pydantic schema validation for responses
                                 |
                                 v
                    [ backend/main.py ]
       - Unifies static findings and AI reasoning
       - Preserves static findings if AI is unavailable
                                 |
                                 v
                    [ backend/cli.py ]
       - Formats report for Console (Human-readable text or JSON)
```

### Module Responsibilities

- **`backend/analyzer.py`**: Deterministically parses Python tracebacks, extracting exception types, messages, file paths, line numbers, function names, and frame sequences.
- **`backend/context_extractor.py`**: Safely retrieves a configurable window of source code lines around the failing line while enforcing strict security controls.
- **`backend/investigator.py`**: Orchestrates traceback analysis and source-code context retrieval into a structured investigation report.
- **`backend/ai_analyzer.py`**: Interacts with the Gemini API using typed Pydantic response schemas (`RootCauseResponseSchema`) to produce root causes, explanations, fix suggestions, and confidence scores.
- **`backend/main.py`**: The central orchestrator providing `diagnose_defect()`, coordinating static investigation and AI analysis into a unified diagnostic report.
- **`backend/cli.py`**: Command-line interface supporting text and JSON output formats, file inputs, and standard input piping.

---

## Key Features

- **Deterministic Traceback Parsing**: Accurately parses standard library exceptions, custom exception classes, multi-line error messages, chained frames, and exceptions without messages (e.g., `KeyboardInterrupt`).
- **Secure Code Context Extraction**: Resolves target source files and extracts formatted code snippets with target-line markers (`>`) without running code.
- **Structured AI Root Cause Analysis**: Leverages Google Gemini models to provide root causes, detailed explanations, suggested code patches, confidence ratings (`high`, `medium`, `low`), and supporting evidence.
- **Graceful Partial Degradation**: When API keys are absent or network requests fail, all static investigation data and code snippets are preserved.
- **Prompt Injection Defense**: Sanitizes and encapsulates traceback logs and source code into structured prompts, validating responses against strict schemas.
- **Dual Output Formats**: Human-readable formatted terminal reports for developers, and machine-readable JSON for integration into CI/CD pipelines.

---

## Security & Sandboxing Model

Security and safety are core design principles of TraceLens AI:

1. **Zero Code Execution**: Analyzed code is **never imported, evaluated (`eval`), or executed**. Source files are read strictly as static text data.
2. **Project Root Jail**: File extraction is strictly confined to an explicitly supplied `--root` directory. Attempts to escape via relative paths (`../../`) or symlinks are blocked.
3. **Sensitive File Protection**: Automatically blocks access to:
   - Environment configurations: `.env`, `.env.*`
   - Cryptographic keys & certs: `.key`, `.pem`, `.pfx`, `.p12`, `.crt`, `.der`
   - SSH & credentials: `id_rsa`, `id_ed25519`, `.netrc`, `.npmrc`, `.pypirc`
   - Protected directories: `.git`, `.ssh`, `.aws`, `.gnupg`
   - Files matching substrings like `credential`, `secret`, `password`, `private_key`
4. **Secret Leakage Prevention**: API keys and environment secrets are never logged, printed, or included in diagnostic reports or JSON output.

---

## Prerequisites & Installation

### Prerequisites
- **Operating System**: Windows 10/11 (or Linux/macOS)
- **Python**: Version **3.11.9**

### Setup Instructions

1. **Clone or Navigate to the Workspace**:
   ```powershell
   cd C:\Users\hrush\Projects\TraceLensAI
   ```

2. **Create the Python 3.11 Virtual Environment**:
   ```powershell
   py -3.11 -m venv .venv
   ```

3. **Activate the Virtual Environment**:
   - **PowerShell**:
     ```powershell
     .\.venv\Scripts\Activate.ps1
     ```
   - **Command Prompt (cmd.exe)**:
     ```cmd
     .\.venv\Scripts\activate.bat
     ```

4. **Install Dependencies**:
   Install the official Google GenAI SDK:
   ```powershell
   .\.venv\Scripts\pip.exe install google-genai
   ```

---

## Gemini API Configuration

TraceLens AI uses the official Google GenAI SDK (`google-genai`).

### Setting the API Key

Set your Gemini API key in your terminal session:

- **PowerShell**:
  ```powershell
  $env:GEMINI_API_KEY = "your-gemini-api-key"
  ```
- **Command Prompt**:
  ```cmd
  set GEMINI_API_KEY=your-gemini-api-key
  ```
- **Bash**:
  ```bash
  export GEMINI_API_KEY="your-gemini-api-key"
  ```

### Optional Model Override

By default, TraceLens AI uses `gemini-3.8-flash`. You can override this using the environment variable `GEMINI_MODEL` or the CLI flag `--model`:

```powershell
$env:GEMINI_MODEL = "gemini-2.5-pro"
```

### Offline / Partial Mode

If `GEMINI_API_KEY` is not set, TraceLens AI runs in **offline mode**. It completes the full static traceback analysis and source context extraction, reports status as `PARTIAL`, and outputs static findings without crashing.

---

## CLI Usage Guide

TraceLens AI provides a command-line interface in [`backend/cli.py`](./backend/cli.py).

### Command-Line Arguments

| Flag | Long Flag | Description | Default |
|---|---|---|---|
| `-f` | `--file` | Path to a text file containing the Python traceback. | `None` (reads stdin) |
| `-r` | `--root` | Project root directory for source code context restriction. | `.` (current directory) |
| | `--format` | Output format: `text` (human-readable) or `json`. | `text` |
| `-w` | `--window-size` | Number of context lines before and after failing line. | `5` |
| `-m` | `--model` | Gemini model name override. | `gemini-3.8-flash` |
| | `--demo` | Run in demonstration mode with mock AI (no API key or network required). | `False` |

### Examples

#### 1. Analyze a Traceback File (Human-Readable Text)
```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format text
```

#### 2. Analyze and Output Structured JSON
```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/02_key_error/traceback.txt --root . --format json
```

#### 3. Pipe Traceback via Standard Input
```powershell
Get-Content sample_bugs/03_file_not_found/traceback.txt | .\.venv\Scripts\python.exe backend/cli.py --root . --format text
```

#### 4. Customize Context Window Size
```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/04_index_error/traceback.txt --root . --window-size 3
```

#### 5. Demonstration Mode (No API Key or Network Access Required)
```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --demo
```

---

## Demonstration Bugs Library

A demonstration library of five reproducible bug cases is located in [`sample_bugs/`](./sample_bugs). Each case provides a self-contained Python source file, an illustrative recorded traceback, and a dedicated README:

| # | Directory | Defect Type | Failing Location | Trigger Condition |
|---|---|---|---|---|
| **01** | [`01_zero_division/`](./sample_bugs/01_zero_division/) | `ZeroDivisionError` | `calculate_average.py:8` | Dividing sum by `len([]) == 0` |
| **02** | [`02_key_error/`](./sample_bugs/02_key_error/) | `KeyError` | `user_profile.py:6` | Subscripting missing key `"email"` |
| **03** | [`03_file_not_found/`](./sample_bugs/03_file_not_found/) | `FileNotFoundError` | `load_config.py:9` | Opening non-existent config path |
| **04** | [`04_index_error/`](./sample_bugs/04_index_error/) | `IndexError` | `queue_manager.py:7` | Indexing 1-element list at index 1 |
| **05** | [`05_type_error/`](./sample_bugs/05_type_error/) | `TypeError` | `format_price.py:6` | Adding `float` and `str` operands |

### Quick Diagnostic Commands for Sample Bugs

```powershell
# 1. ZeroDivisionError
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root .

# 2. KeyError
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/02_key_error/traceback.txt --root .

# 3. FileNotFoundError
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/03_file_not_found/traceback.txt --root .

# 4. IndexError
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/04_index_error/traceback.txt --root .

# 5. TypeError
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/05_type_error/traceback.txt --root .
```

*(Note: Demonstration source files are never executed. TraceLens AI reads only the recorded traceback files and corresponding source text.)*

---

## Testing & Verification

TraceLens AI features a test suite covering unit, security, error-handling, mock AI integration, and end-to-end sample bug verification.

### Running the Test Suite

Execute the test suite using Python's built-in `unittest` framework:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### Test Suite Structure & Coverage

| Test Module | Coverage Area | Tests | Status |
|---|---|:---:|:---:|
| [`tests/test_analyzer.py`](./tests/test_analyzer.py) | Traceback parsing, built-in/custom exceptions, edge cases | 16 | 16 Passed |
| [`tests/test_context_extractor.py`](./tests/test_context_extractor.py) | Path traversal protection, sensitive file blocking, context windows | 25 | 24 Passed, 1 Skipped* |
| [`tests/test_investigator.py`](./tests/test_investigator.py) | Traceback and source context integration, virtual frames | 12 | 12 Passed |
| [`tests/test_ai_analyzer.py`](./tests/test_ai_analyzer.py) | Gemini API mocking, schema validation, prompt injection defense, demo mode | 20 | 20 Passed |
| [`tests/test_main.py`](./tests/test_main.py) | Pipeline orchestration, secret leakage, partial degradation, demo mode | 11 | 11 Passed |
| [`tests/test_cli.py`](./tests/test_cli.py) | CLI argument parsing, text/JSON formatting, exit codes, demo mode | 15 | 15 Passed |
| [`tests/test_sample_bugs.py`](./tests/test_sample_bugs.py) | End-to-end verification of all 5 demonstration bug cases | 6 | 6 Passed |
| **Total** | **Comprehensive Test Suite** | **105** | **104 Passed, 1 Skipped** |

*\* Note: The single skipped test (`test_symlink_escape_outside_root`) verifies symlink traversal defense; Windows environments skip this test when run without administrative privileges or Developer Mode.*

---

## Project Structure

```text
TraceLensAI/
├── backend/
│   ├── __init__.py               # Package initialization
│   ├── analyzer.py               # Deterministic Python traceback parsing engine
│   ├── context_extractor.py      # Secure source-code context extractor with traversal guards
│   ├── investigator.py           # Coordinates traceback analysis and context retrieval
│   ├── ai_analyzer.py            # Google Gemini AI root cause analysis and schema enforcement
│   ├── main.py                   # Central orchestrator (diagnose_defect)
│   └── cli.py                    # Command-line interface (text and JSON outputs)
├── sample_bugs/
│   ├── README.md                 # Sample bugs catalog and execution guide
│   ├── 01_zero_division/         # ZeroDivisionError source, traceback, and README
│   ├── 02_key_error/             # KeyError source, traceback, and README
│   ├── 03_file_not_found/        # FileNotFoundError source, traceback, and README
│   ├── 04_index_error/           # IndexError source, traceback, and README
│   └── 05_type_error/            # TypeError source, traceback, and README
├── tests/
│   ├── test_analyzer.py          # Unit tests for traceback analyzer
│   ├── test_context_extractor.py # Security and functionality tests for context extractor
│   ├── test_investigator.py      # Unit tests for static investigator
│   ├── test_ai_analyzer.py       # Mocked unit tests for Gemini AI analyzer
│   ├── test_main.py              # Integration tests for main diagnostic pipeline
│   ├── test_cli.py               # CLI unit and formatting tests
│   └── test_sample_bugs.py       # End-to-end integration tests for sample bug library
├── .gitignore                    # Python git ignore rules
├── requirements.txt              # Project dependencies
└── README.md                     # Project documentation
```

---

## Limitations & Future Roadmap

### Current Limitations
- **Language Scope**: Currently optimized for Python tracebacks.
- **Single Context Window**: Focuses primarily on the innermost failing frame for code extraction.
- **Static Inspection**: Analyzes source code as static text; cannot inspect dynamic runtime variables or heap state.

### Future Roadmap
- [ ] **Multi-Language Support**: Extend traceback parsing and context extraction to JavaScript/TypeScript, Go, and Java.
- [ ] **Multi-Frame Deep Context**: Simultaneously extract code snippets across all application stack frames.
- [ ] **Git & Blame Correlation**: Correlate failing lines with `git log` and `git blame` to provide commit author and history insights.
- [ ] **Automated Regression Test Synthesis**: Generate executable pytest test cases that reproduce the diagnosed defect.
- [ ] **Interactive Web UI**: Provide a browser-based visualization dashboard for interactive bug investigation.
