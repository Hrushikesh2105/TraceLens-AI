"""TraceLens AI - Source Code Context Extractor Component.

This module safely extracts source-code context surrounding a specified line number.
File access is strictly restricted to an explicitly configured project root,
enforcing path resolution, preventing path traversal and symlink escapes,
and blocking access to sensitive files (such as .env, keys, and credentials).
Source files are never imported, executed, or evaluated.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

# Sensitive file extensions that should never be read
_SENSITIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".key",
        ".pem",
        ".pfx",
        ".p12",
        ".pkcs12",
        ".crt",
        ".der",
        ".kdbx",
    }
)

# Exact filenames (case-insensitive) that should never be read
_SENSITIVE_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".htpasswd",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)

# Sensitive directory names that should never be traversed into
_SENSITIVE_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".ssh",
        ".aws",
        ".gnupg",
    }
)

# Substrings in filenames that indicate secrets or credentials
_SENSITIVE_SUBSTRINGS: tuple[str, ...] = (
    "credential",
    "secret",
    "password",
    "private_key",
    "service_account",
)


def is_sensitive_file(
    file_path: Path,
    custom_excluded_patterns: set[str] | list[str] | None = None,
) -> bool:
    """Determine whether a file is considered sensitive or excluded from inspection.

    Parameters:
        file_path: The resolved Path object to evaluate.
        custom_excluded_patterns: Optional additional patterns or names to exclude.

    Returns:
        True if the file is sensitive or excluded, False otherwise.
    """
    filename_lower = file_path.name.lower()

    # 1. Check exact sensitive filenames
    if filename_lower in _SENSITIVE_EXACT_NAMES:
        return True

    # 2. Check environment files (.env, .env.local, .env.production, etc.)
    if filename_lower.startswith(".env"):
        return True

    # 3. Check sensitive extensions (.key, .pem, etc.)
    if file_path.suffix.lower() in _SENSITIVE_EXTENSIONS:
        return True

    # 4. Check if inside sensitive directories (.git, .ssh, etc.)
    for part in file_path.parts:
        if part.lower() in _SENSITIVE_DIRECTORIES:
            return True

    # 5. Check sensitive substrings (e.g. credentials.json, client_secret.json)
    if any(sub in filename_lower for sub in _SENSITIVE_SUBSTRINGS):
        return True

    # 6. Check custom excluded patterns
    if custom_excluded_patterns:
        for pattern in custom_excluded_patterns:
            pat_lower = pattern.lower()
            if pat_lower == filename_lower or pat_lower in filename_lower:
                return True

    return False


def extract_context(
    file_path: str | Path | None,
    target_line: int | None,
    *,
    project_root: str | Path,
    window_size: int = 5,
    custom_excluded_patterns: set[str] | list[str] | None = None,
) -> dict[str, Any]:
    """Safely extract lines of source code surrounding a target line number.

    Parameters:
        file_path: Relative or absolute path to the target source file.
        target_line: 1-indexed target line number.
        project_root: The root directory to which all file access is restricted.
        window_size: Number of lines to extract before and after the target line.
        custom_excluded_patterns: Optional additional file patterns to block.

    Returns:
        A dictionary containing:
        {
            "success": bool,
            "file_path": str,
            "target_line": int | None,
            "start_line": int | None,
            "end_line": int | None,
            "total_lines": int | None,
            "code_snippet": str | None,
            "formatted_snippet": str | None,
            "lines": list[dict[str, Any]],
            "error": str | None,
        }
    """
    empty_result: dict[str, Any] = {
        "success": False,
        "file_path": str(file_path) if file_path is not None else "",
        "target_line": target_line if isinstance(target_line, int) and not isinstance(target_line, bool) else None,
        "start_line": None,
        "end_line": None,
        "total_lines": None,
        "code_snippet": None,
        "formatted_snippet": None,
        "lines": [],
        "error": None,
    }

    # Step 1: Validate project_root
    if not project_root:
        empty_result["error"] = "Project root directory must be specified."
        return empty_result

    try:
        root_path = Path(project_root).resolve()
    except Exception as exc:
        empty_result["error"] = f"Invalid project root path: {exc}"
        return empty_result

    if not root_path.exists() or not root_path.is_dir():
        empty_result["error"] = f"Project root does not exist or is not a directory: {project_root}"
        return empty_result

    # Step 2: Validate file_path input
    if file_path is None or (isinstance(file_path, str) and not file_path.strip()):
        empty_result["error"] = "File path must not be empty or None."
        return empty_result

    try:
        raw_path = Path(file_path)
    except Exception as exc:
        empty_result["error"] = f"Invalid file path syntax: {exc}"
        return empty_result

    # Step 3: Resolve path and prevent path traversal / symlink escapes
    try:
        if raw_path.is_absolute():
            resolved_target = raw_path.resolve()
        else:
            resolved_target = (root_path / raw_path).resolve()

        # Check containment within project_root
        if not resolved_target.is_relative_to(root_path) or resolved_target == root_path:
            empty_result["error"] = "Path traversal forbidden: requested file is outside project root."
            return empty_result
    except Exception as exc:
        empty_result["error"] = f"Security check failed during path resolution: {exc}"
        return empty_result

    empty_result["file_path"] = str(resolved_target)

    # Step 4: Check for sensitive or excluded files
    if is_sensitive_file(resolved_target, custom_excluded_patterns):
        empty_result["error"] = f"Access to sensitive or excluded file is forbidden: {resolved_target.name}"
        return empty_result

    # Step 5: Check file existence and type
    if not resolved_target.exists():
        empty_result["error"] = f"File not found: {resolved_target.name}"
        return empty_result

    if not resolved_target.is_file():
        empty_result["error"] = f"Target path is not a regular file: {resolved_target.name}"
        return empty_result

    # Step 6: Validate line number
    if not isinstance(target_line, int) or isinstance(target_line, bool) or target_line < 1:
        empty_result["error"] = f"Invalid line number: {target_line}. Line number must be an integer >= 1."
        return empty_result

    # Step 7: Read source file safely without execution
    try:
        with open(resolved_target, "r", encoding="utf-8", errors="replace") as f:
            file_lines = f.readlines()
    except Exception as exc:
        empty_result["error"] = f"Unable to read file: {exc}"
        return empty_result

    total_lines = len(file_lines)
    empty_result["total_lines"] = total_lines

    if total_lines == 0:
        empty_result["error"] = "File is empty."
        return empty_result

    if target_line > total_lines:
        empty_result["error"] = f"Target line {target_line} exceeds total file lines ({total_lines})."
        return empty_result

    # Step 8: Calculate context window bounds (1-indexed)
    valid_window = max(0, int(window_size)) if isinstance(window_size, int) and not isinstance(window_size, bool) else 5
    start_line = max(1, target_line - valid_window)
    end_line = min(total_lines, target_line + valid_window)

    extracted_lines: list[dict[str, Any]] = []
    snippet_parts: list[str] = []
    formatted_parts: list[str] = []

    for line_idx in range(start_line - 1, end_line):
        line_num = line_idx + 1
        content = file_lines[line_idx].rstrip("\r\n")
        is_target = (line_num == target_line)

        extracted_lines.append(
            {
                "line_number": line_num,
                "content": content,
                "is_target": is_target,
            }
        )
        snippet_parts.append(content)
        marker = ">" if is_target else " "
        formatted_parts.append(f"{marker} {line_num:4d} | {content}")

    return {
        "success": True,
        "file_path": str(resolved_target),
        "target_line": target_line,
        "start_line": start_line,
        "end_line": end_line,
        "total_lines": total_lines,
        "code_snippet": "\n".join(snippet_parts),
        "formatted_snippet": "\n".join(formatted_parts),
        "lines": extracted_lines,
        "error": None,
    }


if __name__ == "__main__":
    import json

    # Quick demo using this file itself
    current_file = Path(__file__).resolve()
    project_dir = current_file.parent.parent

    print(f"Extracting context from {current_file.name} around line 100:")
    result = extract_context(
        current_file,
        100,
        project_root=project_dir,
        window_size=3,
    )
    print("Formatted snippet:")
    print(result["formatted_snippet"])
