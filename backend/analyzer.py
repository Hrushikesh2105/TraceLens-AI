"""TraceLens AI - Traceback Analyzer Component.

This module provides deterministic, rule-based parsing of Python tracebacks
using only Python standard library utilities. It extracts structured information
such as exception types, error messages, filenames, line numbers, and function names
without executing any untrusted code.
"""

from __future__ import annotations

import builtins
import re
from typing import Any

# Regular expression to match Python stack frame lines:
# Example: '  File "app.py", line 42, in process_data'
_FRAME_PATTERN = re.compile(
    r'^\s*File\s+"(?P<file>[^"]+)",\s+line\s+(?P<line>\d+)(?:,\s+in\s+(?P<func>.+))?'
)

# Regular expression to match Python exception lines:
# Examples:
#   'ZeroDivisionError: division by zero'
#   'custom.module.DatabaseError: Connection lost'
#   'KeyboardInterrupt'
_EXCEPTION_PATTERN = re.compile(
    r"^(?P<type>[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)"
    r"(?::\s*(?P<message>.*))?$"
)

# Common suffix words or names for Python exception classes
_COMMON_EXCEPTION_SUFFIXES = (
    "Error",
    "Exception",
    "Warning",
    "Interrupt",
    "Exit",
)

# Set of standard built-in exception class names introspected from builtins
_BUILTIN_EXCEPTIONS: frozenset[str] = frozenset(
    name
    for name, obj in vars(builtins).items()
    if isinstance(obj, type) and issubclass(obj, BaseException)
)


def _is_probable_exception_name(name: str) -> bool:
    """Check if an identifier matches a built-in or custom Python exception name."""
    unqualified = name.split(".")[-1]
    if unqualified in _BUILTIN_EXCEPTIONS:
        return True
    if any(unqualified.endswith(suffix) for suffix in _COMMON_EXCEPTION_SUFFIXES):
        return True
    return False


def analyze_traceback(traceback_text: str | None) -> dict[str, Any]:
    """Parse a Python traceback string and extract structured error details.

    Parameters:
        traceback_text: Raw string containing a Python traceback or exception log.

    Returns:
        A dictionary with the following structure:
        {
            "is_valid": bool,               # True if a traceback or exception was parsed
            "exception_type": str | None,   # E.g. "ZeroDivisionError"
            "exception_message": str | None,# E.g. "division by zero"
            "file_name": str | None,        # Filename of the deepest failing frame
            "line_number": int | None,      # Line number of the deepest failing frame
            "function_name": str | None,    # Function name of the deepest failing frame
            "code_context": str | None,     # Source line text if present in traceback
            "frames": list[dict],           # All parsed frames in call order
            "raw_traceback": str,           # The original input text
        }
    """
    empty_result: dict[str, Any] = {
        "is_valid": False,
        "exception_type": None,
        "exception_message": None,
        "file_name": None,
        "line_number": None,
        "function_name": None,
        "code_context": None,
        "frames": [],
        "raw_traceback": traceback_text if isinstance(traceback_text, str) else "",
    }

    # Guard: handle None, non-string, or blank input gracefully
    if not isinstance(traceback_text, str) or not traceback_text.strip():
        return empty_result

    try:
        lines = [line.rstrip() for line in traceback_text.strip().splitlines()]
        frames: list[dict[str, Any]] = []
        i = 0

        # Step 1: Scan lines for stack frames
        while i < len(lines):
            line = lines[i]
            frame_match = _FRAME_PATTERN.match(line)

            if frame_match:
                file_name = frame_match.group("file")
                line_number = int(frame_match.group("line"))
                function_name = frame_match.group("func")
                code_context = None

                # Look ahead for optional source code line(s)
                if i + 1 < len(lines):
                    next_line = lines[i + 1]
                    # If next line is not another frame and not the start of traceback
                    if not _FRAME_PATTERN.match(next_line) and not next_line.startswith("Traceback"):
                        # In Python 3.11+, caret lines like '  ~~~^~~~' may appear
                        if not all(c in " ~^|" for c in next_line.strip()):
                            code_context = next_line.strip()
                            i += 1

                frames.append(
                    {
                        "file_name": file_name,
                        "line_number": line_number,
                        "function_name": function_name,
                        "code_context": code_context,
                    }
                )
            i += 1

        # Step 2: Identify exception type and message
        exception_type: str | None = None
        exception_message: str | None = None

        # Traceback exception lines are typically at the end of the traceback.
        # We search backwards from the last line to find the exception definition.
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("Traceback"):
                continue

            # Skip caret-only annotation lines (PEP 657 in Python 3.11)
            if all(c in " ~^|" for c in stripped):
                continue

            exc_match = _EXCEPTION_PATTERN.match(stripped)
            if exc_match:
                candidate_type = exc_match.group("type")
                candidate_msg = exc_match.group("message")

                # Only accept candidates that match built-in or custom exception patterns
                if _is_probable_exception_name(candidate_type):
                    exception_type = candidate_type
                    # If no colon was present, message is None; otherwise strip extra spaces
                    exception_message = candidate_msg.strip() if candidate_msg is not None else None
                    break

        # Step 3: Populate deepest failing frame details (if frames exist)
        deepest_file = None
        deepest_line = None
        deepest_func = None
        deepest_code = None

        if frames:
            last_frame = frames[-1]
            deepest_file = last_frame["file_name"]
            deepest_line = last_frame["line_number"]
            deepest_func = last_frame["function_name"]
            deepest_code = last_frame["code_context"]

        is_valid = bool(exception_type is not None or len(frames) > 0)

        return {
            "is_valid": is_valid,
            "exception_type": exception_type,
            "exception_message": exception_message,
            "file_name": deepest_file,
            "line_number": deepest_line,
            "function_name": deepest_func,
            "code_context": deepest_code,
            "frames": frames,
            "raw_traceback": traceback_text,
        }

    except Exception:
        # Fallback: guarantee no crashes on unexpected input formats
        return empty_result


if __name__ == "__main__":
    import json

    sample_traceback = """Traceback (most recent call last):
  File "app.py", line 42, in process_data
    result = compute(item)
  File "utils.py", line 15, in compute
    return 10 / divisor
ZeroDivisionError: division by zero
"""
    print("Testing Traceback Analyzer with a sample error:")
    parsed = analyze_traceback(sample_traceback)
    print(json.dumps(parsed, indent=2))
