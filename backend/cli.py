"""TraceLens AI - Command Line Interface.

Provides a minimal, maintainable CLI entrypoint to diagnose software defects
from a traceback file or standard input using `backend.main.diagnose_defect`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

# Ensure project root is on sys.path when executed directly as a script (e.g. python backend/cli.py)
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from backend.main import diagnose_defect


def _format_text_report(report: dict[str, Any]) -> str:
    """Format a unified diagnostic report dictionary as readable console text."""
    status = report.get("status", "unknown").upper()
    summary = report.get("summary", "No summary available.")
    defect = report.get("defect") or {}
    investigation = report.get("investigation") or {}
    source_ctx = investigation.get("source_context")
    ai = report.get("ai_analysis") or {}
    limitations = report.get("all_limitations") or []

    lines = [
        "=" * 80,
        "TraceLens AI - Diagnostic Report",
        "=" * 80,
        f"Status  : {status}",
        f"Summary : {summary}",
        "",
        "--- Defect Details ---",
        f"  Exception : {defect.get('exception_type') or 'Not identified'}",
        f"  Message   : {defect.get('exception_message') or 'None'}",
        f"  Location  : {defect.get('file_name') or 'Unknown'}:{defect.get('line_number') or '?'} "
        f"({defect.get('function_name') or 'unknown'})",
    ]

    # Source code context
    if source_ctx and isinstance(source_ctx, dict) and source_ctx.get("success"):
        snippet = source_ctx.get("formatted_snippet") or source_ctx.get("code_snippet") or ""
        lines.extend(["", "--- Source Context ---", snippet])
    else:
        lines.extend(["", "--- Source Context ---", "  (Source context unavailable)"])

    # AI Analysis section
    lines.extend(["", "--- Root Cause Analysis ---"])
    if ai.get("success"):
        if ai.get("is_mock"):
            lines.append("  * MODE: DEMO / MOCK ANALYSIS (Local deterministic simulation, no Gemini API calls) *")
        lines.extend(
            [
                f"  Root Cause    : {ai.get('root_cause') or 'N/A'}",
                f"  Confidence    : {ai.get('confidence') or 'N/A'}",
                f"  Explanation   : {ai.get('explanation') or 'N/A'}",
                f"  Suggested Fix : {ai.get('suggested_fix') or 'N/A'}",
            ]
        )
        evidence = ai.get("evidence") or []
        if evidence:
            lines.append("  Evidence:")
            for ev in evidence:
                lines.append(f"    - {ev}")
    else:
        err = ai.get("error") or "AI analysis was not performed."
        lines.append(f"  AI Analysis Unavailable: {err}")

    # Limitations section
    if limitations:
        lines.extend(["", "--- Diagnostic Limitations ---"])
        for lim in limitations:
            lines.append(f"  - {lim}")

    lines.append("=" * 80)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Construct the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="tracelens",
        description="TraceLens AI: Automated bug investigation and root-cause analysis.",
    )
    parser.add_argument(
        "-f",
        "--file",
        dest="traceback_file",
        type=str,
        default=None,
        help="Path to a text file containing the Python traceback.",
    )
    parser.add_argument(
        "-r",
        "--root",
        dest="project_root",
        type=str,
        default=".",
        help="Project root directory for source code context (default: current directory).",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["text", "json"],
        default="text",
        help="Output format: 'text' (default) or 'json'.",
    )
    parser.add_argument(
        "-w",
        "--window-size",
        dest="window_size",
        type=int,
        default=5,
        help="Number of context lines before and after the failing line (default: 5).",
    )
    parser.add_argument(
        "-m",
        "--model",
        dest="model",
        type=str,
        default=None,
        help="Gemini model override (defaults to GEMINI_MODEL or gemini-3.8-flash).",
    )
    parser.add_argument(
        "--demo",
        dest="demo",
        action="store_true",
        default=False,
        help="Run in demonstration mode with mock AI analysis (no API key or network required).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint function returning exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Validate window_size
    if args.window_size < 0:
        sys.stderr.write("Error: --window-size must be a non-negative integer (>= 0).\n")
        return 2

    # Validate project_root
    root_path = Path(args.project_root).resolve()
    if not root_path.exists() or not root_path.is_dir():
        sys.stderr.write(f"Error: Project root does not exist or is not a directory: {args.project_root}\n")
        return 1

    # Read traceback from file or stdin
    traceback_text = ""
    if args.traceback_file:
        tb_path = Path(args.traceback_file)
        if not tb_path.exists() or not tb_path.is_file():
            sys.stderr.write(f"Error: Traceback file not found: {args.traceback_file}\n")
            return 1
        try:
            with open(tb_path, "r", encoding="utf-8", errors="replace") as f:
                traceback_text = f.read()
        except Exception as exc:
            sys.stderr.write(f"Error: Unable to read traceback file: {exc}\n")
            return 1
    else:
        # Read from stdin
        if not sys.stdin.isatty():
            traceback_text = sys.stdin.read()

    if not traceback_text.strip():
        sys.stderr.write(
            "Error: No traceback input provided. Specify a file via --file or pipe via standard input.\n"
        )
        return 1

    # Execute diagnostic pipeline
    report = diagnose_defect(
        traceback_text,
        project_root=root_path,
        window_size=args.window_size,
        model=args.model,
        demo=args.demo,
    )

    # Output report
    if args.output_format == "json":
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(_format_text_report(report) + "\n")

    return 1 if report.get("status") == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
