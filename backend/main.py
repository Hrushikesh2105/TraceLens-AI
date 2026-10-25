"""TraceLens AI - Main Diagnostic Orchestrator.

This module provides the central entrypoint for the TraceLens AI pipeline,
coordinating traceback parsing, secure source-code extraction, and AI-driven
root-cause analysis into a unified diagnostic report.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from google import genai

from backend.ai_analyzer import analyze_root_cause
from backend.investigator import investigate_bug


def _generate_summary(defect: dict[str, Any], investigation_status: str) -> str:
    """Generate a concise human-readable defect summary."""
    if investigation_status == "failed":
        return "Investigation failed: unable to process input traceback or project root."

    exc = defect.get("exception_type") or "UnknownException"
    msg = f": {defect['exception_message']}" if defect.get("exception_message") else ""

    location_parts = []
    if defect.get("file_name"):
        file_part = defect["file_name"]
        if defect.get("line_number") is not None:
            file_part += f":{defect['line_number']}"
        location_parts.append(file_part)
    if defect.get("function_name"):
        location_parts.append(f"in {defect['function_name']}")

    location_str = f" ({', '.join(location_parts)})" if location_parts else ""
    return f"{exc}{msg}{location_str}"


def diagnose_defect(
    traceback_text: str | None,
    *,
    project_root: str | Path,
    window_size: int = 5,
    api_key: str | None = None,
    model: str | None = None,
    client: genai.Client | None = None,
    custom_excluded_patterns: set[str] | list[str] | None = None,
    demo: bool = False,
) -> dict[str, Any]:
    """Execute the end-to-end bug investigation and AI diagnosis pipeline.

    Workflow:
    1. Static Investigation: Parse traceback and safely retrieve source context
       strictly within `project_root`.
    2. Guard Check: If investigation fails, stop and return the failure report
       without invoking the AI analyzer.
    3. AI Root-Cause Analysis: If investigation produces valid diagnostic data,
       submit the report to Gemini for root-cause inference and remediation advice.
    4. Report Unification: Combine static investigation, source snippets, AI analysis,
       and unified limitations into a comprehensive diagnostic report.

    Parameters:
        traceback_text: Raw traceback text or error log to diagnose.
        project_root: The root directory to which all file access is strictly restricted.
        window_size: Number of context lines before and after the affected line.
        api_key: Optional explicit Gemini API key (defaults to GEMINI_API_KEY env var).
        model: Optional explicit Gemini model (defaults to GEMINI_MODEL env var or default).
        client: Optional pre-configured `genai.Client` instance (for testing/mocking).
        custom_excluded_patterns: Optional additional sensitive file patterns to block.

    Returns:
        A unified diagnostic report dictionary:
        {
            "status": "success" | "partial" | "failed",
            "summary": str,
            "defect": {
                "exception_type": str | None,
                "exception_message": str | None,
                "file_name": str | None,
                "line_number": int | None,
                "function_name": str | None,
            },
            "investigation": {
                "status": "success" | "partial" | "failed",
                "source_context": dict[str, Any] | None,
                "frames": list[dict[str, Any]],
                "limitations": list[str],
            },
            "ai_analysis": {
                "success": bool,
                "root_cause": str | None,
                "explanation": str | None,
                "suggested_fix": str | None,
                "confidence": str | None,
                "evidence": list[str],
                "limitations": list[str],
                "error": str | None,
            },
            "all_limitations": list[str],
        }
    """
    # Step 1: Run static investigation
    investigation = investigate_bug(
        traceback_text,
        project_root=project_root,
        window_size=window_size,
        custom_excluded_patterns=custom_excluded_patterns,
    )

    defect: dict[str, Any] = {
        "exception_type": investigation.get("exception_type"),
        "exception_message": investigation.get("exception_message"),
        "file_name": investigation.get("file_name"),
        "line_number": investigation.get("line_number"),
        "function_name": investigation.get("function_name"),
    }

    summary = _generate_summary(defect, investigation["status"])
    all_limitations: list[str] = list(investigation.get("limitations") or [])

    # Step 2: Handle failed investigations (stop before AI call)
    if investigation["status"] == "failed":
        ai_failure_limitation = "AI analysis was skipped because initial traceback investigation failed."
        if ai_failure_limitation not in all_limitations:
            all_limitations.append(ai_failure_limitation)

        return {
            "status": "failed",
            "summary": summary,
            "defect": defect,
            "investigation": {
                "status": "failed",
                "source_context": None,
                "frames": [],
                "limitations": investigation.get("limitations", []),
            },
            "ai_analysis": {
                "success": False,
                "root_cause": None,
                "explanation": None,
                "suggested_fix": None,
                "confidence": None,
                "evidence": [],
                "limitations": [ai_failure_limitation],
                "error": "Investigation failed: cannot run AI root cause analysis.",
                "is_mock": False,
            },
            "all_limitations": all_limitations,
        }

    # Step 3: Run AI root-cause analysis
    ai_result = analyze_root_cause(
        investigation,
        api_key=api_key,
        model=model,
        client=client,
        demo=demo,
    )

    # Merge any additional AI-identified limitations
    for lim in ai_result.get("limitations") or []:
        if lim and lim not in all_limitations:
            all_limitations.append(str(lim))

    # Step 4: Determine overall pipeline status
    # - "success": Both static investigation AND AI analysis succeeded.
    # - "partial": Static investigation succeeded partially (e.g. missing file)
    #              OR AI analysis failed/was unavailable, preserving static findings.
    # - "failed": Initial investigation failed (handled in Step 2 above).
    if investigation["status"] == "success" and ai_result.get("success") is True:
        overall_status = "success"
    else:
        overall_status = "partial"

    return {
        "status": overall_status,
        "summary": summary,
        "defect": defect,
        "investigation": {
            "status": investigation["status"],
            "source_context": investigation.get("source_context"),
            "frames": investigation.get("frames", []),
            "limitations": investigation.get("limitations", []),
        },
        "ai_analysis": ai_result,
        "all_limitations": all_limitations,
    }


# Convenience alias
run_diagnostic_pipeline = diagnose_defect
