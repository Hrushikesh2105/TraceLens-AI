"""TraceLens AI - Secret Scanner & Redaction Component.

Provides pre-flight detection and redaction of credentials, API keys, tokens,
passwords, and private keys within source code, tracebacks, and student projects.

Guarantees:
- Secrets are detected and masked before any diagnostic data reaches Gemini.
- Full secret values are never printed, logged, or returned in diagnostic reports.
- Redaction replaces sensitive tokens with structured redaction markers.
- Common student placeholders and test strings are excluded to prevent false positives.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
from typing import Any

try:
    from backend.context_extractor import is_sensitive_file
except ModuleNotFoundError:
    from context_extractor import is_sensitive_file  # type: ignore[no-redef]

# Common student placeholders and dummy values to exclude from secret matches
_COMMON_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "your_api_key_here",
        "your_api_key",
        "your-api-key",
        "your-api-key-here",
        "your_key_here",
        "your-key-here",
        "your_token_here",
        "your-token-here",
        "your_password_here",
        "your-password-here",
        "insert_key_here",
        "insert_token_here",
        "insert_api_key_here",
        "insert_password_here",
        "my_api_key",
        "my_secret_key",
        "my_password",
        "change_me",
        "changeme",
        "example",
        "example_key",
        "sample",
        "sample_key",
        "dummy",
        "dummy_key",
        "dummy_token",
        "dummy_password",
        "dummy_secret",
        "test",
        "test_key",
        "test_token",
        "test_secret",
        "test_password",
        "placeholder",
        "secret",
        "password",
        "api_key",
        "token",
        "none",
        "null",
        "true",
        "false",
        "admin",
        "root",
        "123456",
        "12345678",
        "123456789",
        "password123",
        "string",
        "default",
    }
)

# Text file extensions eligible for secret scanning
_SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".json",
        ".yaml",
        ".yml",
        ".txt",
        ".cfg",
        ".ini",
        ".toml",
        ".md",
        ".sh",
        ".bat",
        ".ps1",
        ".env.example",
    }
)

# Directory names to skip entirely during recursive scanning
_SKIP_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".tox",
        "build",
        "dist",
        "node_modules",
        ".idea",
        ".vscode",
    }
)


@dataclass(frozen=True)
class SecretFinding:
    """Represents a detected secret finding with masked representation."""

    category: str
    line_number: int | None
    file_name: str | None
    masked_value: str
    confidence: str  # "high" | "medium"

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to dictionary format."""
        return asdict(self)


def is_placeholder(value: str) -> bool:
    """Determine whether a candidate secret string is an obvious placeholder."""
    cleaned = value.strip().strip("'\"").strip()
    if not cleaned or len(cleaned) < 4:
        return True

    lower = cleaned.lower()
    if lower in _COMMON_PLACEHOLDERS:
        return True

    # Check for prefix or suffix patterns indicating placeholders
    for p in ("your_", "your-", "test_", "test-", "dummy_", "dummy-", "example_", "example-", "sample_", "sample-"):
        if lower.startswith(p):
            return True

    # Low character diversity check (e.g. "xxxxxxxxx", "0000000000")
    if len(set(lower)) <= 2 and len(cleaned) >= 6:
        return True

    return False


def mask_secret(value: str, category: str) -> str:
    """Create a safe, masked representation of a secret value.

    Guarantees the raw secret value is never revealed.
    """
    clean = value.strip()
    if "Private Key" in category:
        return "-----BEGIN [REDACTED PRIVATE KEY]-----"
    if "Password" in category:
        return "***REDACTED***"

    if len(clean) <= 8:
        return "***REDACTED***"

    # Show first 4 characters and last 3 characters
    return f"{clean[:4]}...{clean[-3:]}"


# Specific regular expression patterns for supported secret categories
_SECRET_RULES: list[dict[str, Any]] = [
    {
        "category": "Google API Key",
        "pattern": re.compile(r"\bAIza[0-9A-Za-z-_]{34,36}\b"),
        "redaction_tag": "[REDACTED_GOOGLE_API_KEY]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "OpenAI API Key",
        "pattern": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        "redaction_tag": "[REDACTED_OPENAI_API_KEY]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "GitHub Token",
        "pattern": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b"),
        "redaction_tag": "[REDACTED_GITHUB_TOKEN]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "AWS Access Key",
        "pattern": re.compile(r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"),
        "redaction_tag": "[REDACTED_AWS_ACCESS_KEY]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "Slack Token",
        "pattern": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "redaction_tag": "[REDACTED_SLACK_TOKEN]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "Private Key",
        "pattern": re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|"
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
        ),
        "redaction_tag": "[REDACTED_PRIVATE_KEY]",
        "confidence": "high",
        "group": 0,
    },
    {
        "category": "Hardcoded API Key",
        "pattern": re.compile(
            r"""(?i)\b(?:[a-zA-Z0-9_]*api[_-]?key|[a-zA-Z0-9_]*access[_-]?token|[a-zA-Z0-9_]*auth[_-]?token|secret[_-]?key)\s*[:=]\s*['"]([a-zA-Z0-9_\-]{16,})['"]"""
        ),
        "redaction_tag": "[REDACTED_API_KEY]",
        "confidence": "medium",
        "group": 1,
    },
    {
        "category": "Hardcoded Password",
        "pattern": re.compile(
            r"""(?i)\b(?:[a-zA-Z0-9_]*password|[a-zA-Z0-9_]*passwd|[a-zA-Z0-9_]*pwd|client[_-]?secret)\s*[:=]\s*['"]([^'"]{6,})['"]"""
        ),
        "redaction_tag": "[REDACTED_PASSWORD]",
        "confidence": "medium",
        "group": 1,
    },
]


def scan_text_for_secrets(
    text: str | None,
    *,
    file_name: str | None = None,
) -> list[SecretFinding]:
    """Scan a string or file content for secrets and return masked findings."""
    if not isinstance(text, str) or not text.strip():
        return []

    findings: list[SecretFinding] = []

    # Calculate line offset table for fast 1-indexed line number lookup
    line_offsets: list[int] = [0]
    for idx, char in enumerate(text):
        if char == "\n":
            line_offsets.append(idx + 1)

    def get_line_number(char_idx: int) -> int:
        for line_num, offset in enumerate(line_offsets, start=1):
            if char_idx < offset:
                return max(1, line_num - 1)
        return len(line_offsets)

    for rule in _SECRET_RULES:
        category = rule["category"]
        regex = rule["pattern"]
        conf = rule["confidence"]
        grp = rule["group"]

        for match in regex.finditer(text):
            val = match.group(grp)
            if not val or is_placeholder(val):
                continue

            line_num = get_line_number(match.start(grp))
            masked = mask_secret(val, category)

            findings.append(
                SecretFinding(
                    category=category,
                    line_number=line_num,
                    file_name=file_name,
                    masked_value=masked,
                    confidence=conf,
                )
            )

    return findings


def redact_secrets(
    text: str | None,
    *,
    file_name: str | None = None,
) -> tuple[str, list[SecretFinding]]:
    """Scan and redact all secrets from text, replacing them with redaction tags.

    Parameters:
        text: Input string to sanitize.
        file_name: Optional filename for attribution in findings.

    Returns:
        A tuple of `(sanitized_text, list[SecretFinding])`.
    """
    if not isinstance(text, str) or not text.strip():
        return text if isinstance(text, str) else "", []

    # Collect all match spans across rules
    spans_to_redact: list[tuple[int, int, str, str, str]] = []
    # (start, end, raw_value, category, redaction_tag)

    for rule in _SECRET_RULES:
        regex = rule["pattern"]
        category = rule["category"]
        tag = rule["redaction_tag"]
        conf = rule["confidence"]
        grp = rule["group"]

        for match in regex.finditer(text):
            val = match.group(grp)
            if not val or is_placeholder(val):
                continue
            start, end = match.span(grp)
            spans_to_redact.append((start, end, val, category, tag, conf))

    if not spans_to_redact:
        return text, []

    # Sort spans in reverse order so replacements do not affect earlier offsets
    # In case of overlapping spans, prefer longer or earlier span
    spans_to_redact.sort(key=lambda s: (s[0], -(s[1] - s[0])))

    # Filter out overlapping sub-spans
    filtered_spans: list[tuple[int, int, str, str, str, str]] = []
    last_end = -1
    for span in sorted(spans_to_redact, key=lambda s: s[0]):
        start, end = span[0], span[1]
        if start >= last_end:
            filtered_spans.append(span)
            last_end = end

    # Calculate line numbers
    line_offsets: list[int] = [0]
    for idx, char in enumerate(text):
        if char == "\n":
            line_offsets.append(idx + 1)

    def get_line_number(char_idx: int) -> int:
        for line_num, offset in enumerate(line_offsets, start=1):
            if char_idx < offset:
                return max(1, line_num - 1)
        return len(line_offsets)

    findings: list[SecretFinding] = []
    sanitized_text = text

    # Apply redactions from end to beginning
    for start, end, val, category, tag, conf in reversed(filtered_spans):
        line_num = get_line_number(start)
        masked = mask_secret(val, category)
        findings.append(
            SecretFinding(
                category=category,
                line_number=line_num,
                file_name=file_name,
                masked_value=masked,
                confidence=conf,
            )
        )
        sanitized_text = sanitized_text[:start] + tag + sanitized_text[end:]

    # Reverse findings so they appear in line order
    findings.reverse()

    return sanitized_text, findings


def scan_project_secrets(
    project_root: str | Path,
    *,
    custom_excluded_patterns: set[str] | list[str] | None = None,
    max_file_size_bytes: int = 1024 * 1024,  # 1 MB max file size for secret scanning
) -> dict[str, Any]:
    """Recursively scan a student project directory for sensitive files and secrets.

    Parameters:
        project_root: Root directory to inspect.
        custom_excluded_patterns: Optional extra sensitive patterns to block.
        max_file_size_bytes: Max file size to scan.

    Returns:
        Structured scan report:
        {
            "has_secrets": bool,
            "total_findings": int,
            "findings": list[dict[str, Any]],
            "scanned_files_count": int,
            "sensitive_files_detected": list[str],
            "warnings": list[str],
            "error": str | None,
        }
    """
    empty_result: dict[str, Any] = {
        "has_secrets": False,
        "total_findings": 0,
        "findings": [],
        "scanned_files_count": 0,
        "sensitive_files_detected": [],
        "warnings": [],
        "error": None,
    }

    if not project_root:
        empty_result["error"] = "Project root must not be empty."
        return empty_result

    root_path = Path(project_root).resolve()
    if not root_path.exists() or not root_path.is_dir():
        empty_result["error"] = f"Project root directory does not exist: {project_root}"
        return empty_result

    findings_list: list[SecretFinding] = []
    sensitive_files: list[str] = []
    scanned_count = 0
    warnings: list[str] = []

    try:
        for current_root, dirs, files in os.walk(root_path):
            curr_path = Path(current_root)

            # Skip ignored directories in-place to avoid descending into them
            dirs[:] = [d for d in dirs if d.lower() not in _SKIP_DIRECTORIES and not d.startswith(".")]

            for file_name in files:
                file_path = curr_path / file_name
                rel_path = str(file_path.relative_to(root_path)).replace("\\", "/")

                # 1. Check for sensitive files (.env, .key, etc.)
                if is_sensitive_file(file_path, custom_excluded_patterns):
                    sensitive_files.append(rel_path)
                    findings_list.append(
                        SecretFinding(
                            category="Sensitive File (.env, key, credential, cert)",
                            line_number=None,
                            file_name=rel_path,
                            masked_value=f"[EXCLUDED SENSITIVE FILE: {file_name}]",
                            confidence="high",
                        )
                    )
                    continue

                # 2. Check extension eligibility
                suffix = file_path.suffix.lower()
                if suffix not in _SCANNABLE_EXTENSIONS and file_name not in _SCANNABLE_EXTENSIONS:
                    continue

                # 3. Check file size
                try:
                    size = file_path.stat().st_size
                    if size > max_file_size_bytes:
                        warnings.append(f"Skipped large file during secret scan: '{rel_path}' ({size} bytes)")
                        continue
                except OSError:
                    continue

                # 4. Read and scan text file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                    scanned_count += 1
                except Exception as exc:
                    warnings.append(f"Could not read '{rel_path}': {exc}")
                    continue

                file_findings = scan_text_for_secrets(content, file_name=rel_path)
                findings_list.extend(file_findings)

        total = len(findings_list)
        empty_result["has_secrets"] = total > 0
        empty_result["total_findings"] = total
        empty_result["findings"] = [f.to_dict() for f in findings_list]
        empty_result["scanned_files_count"] = scanned_count
        empty_result["sensitive_files_detected"] = sensitive_files
        empty_result["warnings"] = warnings
        return empty_result

    except Exception as exc:
        empty_result["error"] = f"Unexpected error while scanning project for secrets: {exc}"
        return empty_result
