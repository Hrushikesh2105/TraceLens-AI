"""TraceLens AI - Smart Fix Preview (Stage 4).

Generates safe, reviewable code fix proposals for detected Python defects.
Enforces strict safeguards:
- Unified diff generation using Python standard library `difflib`.
- Syntax validation via `ast.parse` before proposing or applying changes.
- Stale-file detection via SHA-256 content hashing.
- Path traversal protection (all paths must remain within project root).
- Read-only preview: never modifies files during preview generation.
- Explicit confirmation required to apply fixes.
- Automatic backup creation and full rollback support.
- Zero-execution guarantee: never imports or runs analyzed/modified code.
- Offline and deterministic operation without Gemini or external network dependencies.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
import difflib
import hashlib
import os
from pathlib import Path
import re
from typing import Any

from backend.secret_scanner import redact_secrets


@dataclass(frozen=True)
class FixProposal:
    """Represents a reviewable fix proposal for a static code defect."""

    file_path: str
    line_number: int | None
    rule_id: str
    original_code: str | None
    suggested_code: str | None
    reason: str
    risks: str
    diff: str | None
    can_auto_fix: bool
    manual_review_note: str | None
    original_hash: str
    is_valid_syntax: bool
    suggested_full_code: str | None = None

    def to_dict(self, *, include_full_code: bool = False) -> dict[str, Any]:
        """Serialize proposal to a JSON-compatible, secret-safe dictionary.

        Omits ``suggested_full_code`` by default so unmasked credentials elsewhere
        in a file cannot leak via API payloads or logs, and redacts any secrets
        present in displayed code snippets or diffs.
        """
        d = asdict(self)
        for field_name in (
            "original_code",
            "suggested_code",
            "diff",
            "reason",
            "risks",
            "manual_review_note",
        ):
            val = d.get(field_name)
            if isinstance(val, str) and val:
                sanitized, _ = redact_secrets(val, file_name=self.file_path)
                d[field_name] = sanitized

        if include_full_code:
            full_val = d.get("suggested_full_code")
            if isinstance(full_val, str) and full_val:
                d["suggested_full_code"], _ = redact_secrets(
                    full_val, file_name=self.file_path
                )
        else:
            d.pop("suggested_full_code", None)
        return d


def _hash_content(content: str) -> str:
    """Calculate SHA-256 fingerprint of text content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def generate_unified_diff(original: str, modified: str, file_path: str) -> str:
    """Generate a standard unified diff string between original and modified text."""
    orig_lines = original.splitlines(keepends=True)
    mod_lines = modified.splitlines(keepends=True)
    norm_path = file_path.replace("\\", "/")
    diff = difflib.unified_diff(
        orig_lines,
        mod_lines,
        fromfile=f"a/{norm_path}",
        tofile=f"b/{norm_path}",
    )
    return "".join(diff)


def _safe_resolve_path(project_root: str | Path, file_path: str | Path) -> Path | None:
    """Resolve a target path securely, guaranteeing it resides strictly inside project_root."""
    try:
        root = Path(project_root).resolve()
        target = (root / file_path).resolve()
        if not target.is_relative_to(root):
            return None
        return target
    except Exception:
        return None


def _fix_bare_except(
    lines: list[str], line_num: int
) -> tuple[str, str, str, str]:
    """Generate fix for bare except: -> except Exception:"""
    orig_line = lines[line_num - 1]
    new_line = re.sub(r"\bexcept\s*:", "except Exception:", orig_line)
    reason = (
        "Replaces bare 'except:' (which traps BaseException) with 'except Exception:'. "
        "Behavioral changes: (1) Process termination signals (KeyboardInterrupt/Ctrl+C, SystemExit) "
        "will now propagate cleanly and terminate the program instead of being intercepted. "
        "(2) GeneratorExit will propagate for proper generator cleanup. "
        "(3) Standard runtime exceptions (ValueError, TypeError, KeyError, etc.) remain caught."
    )
    risks = (
        "Any custom exceptions inheriting directly from BaseException instead of Exception "
        "will bypass this handler. Verify domain exception classes inherit from Exception."
    )
    return orig_line, new_line, reason, risks


def _fix_is_literal(
    lines: list[str], line_num: int
) -> tuple[str, str, str, str]:
    """Generate fix for 'is' / 'is not' with literals -> '==' / '!='."""
    orig_line = lines[line_num - 1]
    # Replace 'is not' with '!=' (except when followed by None, True, False)
    new_line = re.sub(r"\bis\s+not\b(?!\s+(?:None|True|False)\b)", "!=", orig_line)
    # Replace 'is' with '==' (except when followed by None, True, False, or 'not')
    new_line = re.sub(r"\bis\b(?!\s+(?:None|True|False|not)\b)", "==", new_line)
    reason = (
        "Replace identity comparison ('is' / 'is not') with equality operator ('==' / '!=') "
        "to check value equivalence rather than memory address identity."
    )
    risks = (
        "If object identity was intentionally required for singletons, verify that 'None' was not intended. "
        "For all literal numbers, strings, and containers, '==' is the correct operator."
    )
    return orig_line, new_line, reason, risks


def _fix_mutable_default(
    lines: list[str], content: str, line_num: int
) -> tuple[list[str], str, str, str, str] | None:
    """Generate fix for mutable default arguments by introducing a None sentinel and initialization."""
    try:
        tree = ast.parse(content)
    except Exception:
        return None

    # Locate the target FunctionDef enclosing line_num
    target_fn: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line_num <= (node.end_lineno or node.lineno + 50):
                target_fn = node
                break

    if not target_fn:
        return None

    # Find the parameter with mutable default
    defaults = target_fn.args.defaults + [d for d in target_fn.args.kw_defaults if d]
    pos_args = target_fn.args.posonlyargs + target_fn.args.args
    # Defaults align with right-most positional arguments
    num_non_default = len(pos_args) - len(target_fn.args.defaults)

    param_name: str | None = None
    init_repr: str = "[]"

    for idx, default in enumerate(target_fn.args.defaults):
        if default.lineno == line_num or target_fn.lineno == line_num:
            arg_idx = num_non_default + idx
            if 0 <= arg_idx < len(pos_args):
                param_name = pos_args[arg_idx].arg
            if isinstance(default, (ast.List, ast.ListComp)):
                init_repr = "[]"
            elif isinstance(default, (ast.Dict, ast.DictComp)):
                init_repr = "{}"
            elif isinstance(default, (ast.Set, ast.SetComp)):
                init_repr = "set()"
            elif isinstance(default, ast.Call) and isinstance(default.func, ast.Name):
                init_repr = f"{default.func.id}()"
            break

    if not param_name:
        return None

    mod_lines = list(lines)
    sig_line = mod_lines[target_fn.lineno - 1]

    # Replace parameter default with None in signature
    pattern = r"\b" + re.escape(param_name) + r"\s*=\s*(?:\[\s*\]|\{\s*\}|set\(\)|list\(\)|dict\(\))"
    new_sig = re.sub(pattern, f"{param_name}=None", sig_line)
    if new_sig == sig_line:
        # Fallback regex if custom formatting
        fallback_pattern = r"\b" + re.escape(param_name) + r"\s*=[^,\)]+"
        new_sig = re.sub(fallback_pattern, f"{param_name}=None", sig_line)

    mod_lines[target_fn.lineno - 1] = new_sig

    # Find insertion point inside function body
    first_stmt = target_fn.body[0]
    indent = " " * first_stmt.col_offset
    insert_lines = [
        f"{indent}if {param_name} is None:",
        f"{indent}    {param_name} = {init_repr}",
    ]

    # Check if first statement is a docstring
    if (
        isinstance(first_stmt, ast.Expr)
        and isinstance(first_stmt.value, ast.Constant)
        and isinstance(first_stmt.value.value, str)
    ):
        insert_idx = first_stmt.end_lineno if hasattr(first_stmt, "end_lineno") else first_stmt.lineno
    else:
        insert_idx = first_stmt.lineno - 1

    mod_lines[insert_idx:insert_idx] = insert_lines

    reason = (
        f"Replace mutable default argument for '{param_name}' with 'None' sentinel "
        f"and initialize fresh '{init_repr}' inside the function body on each invocation."
    )
    risks = (
        f"If a caller explicitly passes '{param_name}=None', it will be treated as requesting "
        f"the default new container '{init_repr}'."
    )
    return mod_lines, sig_line, new_sig, reason, risks


_KNOWN_SIDEEFFECT_MODULES: frozenset[str] = frozenset(
    {
        "pytest",
        "unittest",
        "dotenv",
        "readline",
        "ctypes",
        "matplotlib",
        "logging.config",
        "warnings",
        "sys",
        "builtins",
    }
)

_SIDEEFFECT_COMMENT_PATTERNS: tuple[str, ...] = (
    "noqa",
    "keep",
    "side-effect",
    "side effect",
    "re-export",
    "reexport",
    "plugin",
    "register",
    "setup",
    "unused",
)


def _fix_unused_import(
    lines: list[str], content: str, line_num: int, explanation: str, file_rel: str = ""
) -> tuple[list[str], str, str, str, str] | None:
    """Generate fix for unambiguous unused imports, guarding against side effects and re-exports."""
    # Guard 1: Never auto-remove from __init__.py where imports act as public re-exports
    if Path(file_rel).name == "__init__.py":
        return None

    orig_line = lines[line_num - 1]

    # Guard 2: Inline comments indicating explicit intent or retention
    lower_line = orig_line.lower()
    if any(pat in lower_line for pat in _SIDEEFFECT_COMMENT_PATTERNS):
        return None

    # Guard 3: Extract target name from explanation
    name_match = re.search(r"'([^']+)'", explanation)
    name = name_match.group(1) if name_match else None
    if not name:
        return None

    stripped = orig_line.strip()

    # Guard 4: Known side-effect / initialization modules
    if name in _KNOWN_SIDEEFFECT_MODULES or any(stripped.startswith(f"import {m}") for m in _KNOWN_SIDEEFFECT_MODULES):
        return None

    # Guard 5: Check if module exports symbols via __all__
    if "__all__" in content:
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id == "__all__":
                            if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                                for elt in node.value.elts:
                                    if isinstance(elt, ast.Constant) and elt.value == name:
                                        return None  # Re-exported in __all__
        except Exception:
            pass

    mod_lines = list(lines)

    # Case 1: Standalone single import (e.g. 'import math' or 'from math import sqrt')
    from_standalone_pattern = r"^from\s+[\w\.]+\s+import\s+" + re.escape(name) + r"$"
    if stripped in (f"import {name}", f"import {name} as {name}") or re.match(from_standalone_pattern, stripped):
        mod_lines.pop(line_num - 1)
        reason = f"Removed unused standalone import statement for '{name}'."
        risks = "Verify that this import was not required for module initialization side effects or implicit package re-exports."
        return mod_lines, orig_line, "(line removed)", reason, risks

    # Case 2: Multi-item from-import (e.g. 'from math import sqrt, pi')
    if "from " in orig_line:
        trailing_pat = r",\s*" + re.escape(name) + r"\b"
        leading_pat = r"\b" + re.escape(name) + r"\s*,\s*"
        new_line = re.sub(trailing_pat, "", orig_line)
        if new_line == orig_line:
            new_line = re.sub(leading_pat, "", orig_line)
        if new_line != orig_line:
            mod_lines[line_num - 1] = new_line
            reason = f"Removed unused symbol '{name}' from import statement."
            risks = "Verify that this import was not required for module initialization side effects or implicit package re-exports."
            return mod_lines, orig_line, new_line, reason, risks

    return None


def generate_fix_proposal(
    finding: Any,
    project_root: str | Path,
) -> FixProposal:
    """Generate a safe, validated fix proposal for a static defect finding.

    Parameters:
        finding: A StaticFinding instance or dictionary representing a code finding.
        project_root: Root directory of the project.

    Returns:
        FixProposal dataclass instance detailing proposed changes, diffs, risks, and review notes.
    """
    # Extract finding attributes
    file_rel = ""
    line_num: int | None = None
    rule_id = ""
    explanation = ""
    code_evidence: str | None = None

    if isinstance(finding, dict):
        file_rel = str(finding.get("file_name", "")).strip()
        line_num = finding.get("line_number")
        rule_id = str(finding.get("rule_id", "")).strip()
        explanation = str(finding.get("explanation", "")).strip()
        code_evidence = finding.get("code_evidence")
    else:
        file_rel = str(getattr(finding, "file_name", "")).strip()
        line_num = getattr(finding, "line_number", None)
        rule_id = str(getattr(finding, "rule_id", "")).strip()
        explanation = str(getattr(finding, "explanation", "")).strip()
        code_evidence = getattr(finding, "code_evidence", None)

    # 1. Path safety and traversal checks
    full_path = _safe_resolve_path(project_root, file_rel)
    if not full_path or not file_rel:
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence,
            suggested_code=None,
            reason="Cannot generate proposal: path traversal detected or path outside project root.",
            risks="Rejecting proposed modification outside project bounds for security.",
            diff=None,
            can_auto_fix=False,
            manual_review_note="Path escapes project root; automatic fix rejected.",
            original_hash="",
            is_valid_syntax=False,
        )

    if not full_path.exists() or not full_path.is_file():
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence,
            suggested_code=None,
            reason=f"Target file does not exist on disk: {file_rel}",
            risks="Cannot inspect or modify non-existent file.",
            diff=None,
            can_auto_fix=False,
            manual_review_note="File not found on disk; manual review required.",
            original_hash="",
            is_valid_syntax=False,
        )

    # 2. Read file content and compute hash
    try:
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            original_content = f.read()
    except Exception as exc:
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence,
            suggested_code=None,
            reason=f"Unable to read file: {exc}",
            risks="File read error.",
            diff=None,
            can_auto_fix=False,
            manual_review_note="Unable to read file content.",
            original_hash="",
            is_valid_syntax=False,
        )

    original_hash = _hash_content(original_content)
    lines = original_content.splitlines()

    # 3. Handle rules that require manual review (no safe automated fix)
    if rule_id == "undefined-variable":
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence or (lines[line_num - 1] if line_num and 1 <= line_num <= len(lines) else None),
            suggested_code=None,
            reason="Undefined variables cannot be automatically resolved safely without guessing student intent.",
            risks="Automated guessing could introduce wrong variable names, incorrect initial values, or logic corruption.",
            diff=None,
            can_auto_fix=False,
            manual_review_note=(
                "Manual review required: verify the spelling of the variable name, "
                "ensure it is assigned before this line, or import it if from an external module."
            ),
            original_hash=original_hash,
            is_valid_syntax=True,
        )

    if rule_id == "unreachable-code":
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence or (lines[line_num - 1] if line_num and 1 <= line_num <= len(lines) else None),
            suggested_code=None,
            reason="Unreachable statements cannot be automatically deleted safely without risking loss of intended logic.",
            risks="High risk of losing business logic: deleting unreachable lines might permanently delete intended statements placed accidentally after an early return.",
            diff=None,
            can_auto_fix=False,
            manual_review_note=(
                "Manual review required: check control flow. Move necessary statements before the return/raise/break, "
                "or delete the dead code if confirmed obsolete."
            ),
            original_hash=original_hash,
            is_valid_syntax=True,
        )

    if rule_id == "identical-comparison":
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence or (lines[line_num - 1] if line_num and 1 <= line_num <= len(lines) else None),
            suggested_code=None,
            reason=(
                "Self-comparison ('x == x' or 'x != x') is usually a logic typo, but automatic replacement "
                "with a boolean constant (True/False) is unsafe: custom equality (__eq__), NaN floating-point "
                "values (float('nan') == float('nan') is False), or array types (NumPy/Pandas) alter runtime behavior."
            ),
            risks=(
                "Automated constant substitution could mask intended NaN checks or break expressions expecting "
                "custom __eq__ return objects. Manual review is required to determine intent."
            ),
            diff=None,
            can_auto_fix=False,
            manual_review_note=(
                "Manual review required: verify if another variable was intended (e.g. 'x == target_x'). "
                "If intentionally checking for NaN, use explicit 'math.isnan(x)' instead."
            ),
            original_hash=original_hash,
            is_valid_syntax=True,
        )

    # 4. Generate automated fix proposals for supported finding types
    if line_num is None or not (1 <= line_num <= len(lines)):
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=code_evidence,
            suggested_code=None,
            reason="Invalid or missing line number for finding.",
            risks="Cannot locate affected code snippet.",
            diff=None,
            can_auto_fix=False,
            manual_review_note="Missing line number; manual review required.",
            original_hash=original_hash,
            is_valid_syntax=False,
        )

    orig_snippet: str | None = lines[line_num - 1]
    suggested_snippet: str | None = None
    suggested_full_content: str | None = None
    reason = ""
    risks = ""

    if rule_id == "bare-except":
        orig_s, sugg_s, r_text, risk_text = _fix_bare_except(lines, line_num)
        mod_lines = list(lines)
        mod_lines[line_num - 1] = sugg_s
        suggested_full_content = "\n".join(mod_lines) + ("\n" if original_content.endswith("\n") else "")
        orig_snippet = orig_s
        suggested_snippet = sugg_s
        reason = r_text
        risks = risk_text

    elif rule_id == "is-literal":
        orig_s, sugg_s, r_text, risk_text = _fix_is_literal(lines, line_num)
        mod_lines = list(lines)
        mod_lines[line_num - 1] = sugg_s
        suggested_full_content = "\n".join(mod_lines) + ("\n" if original_content.endswith("\n") else "")
        orig_snippet = orig_s
        suggested_snippet = sugg_s
        reason = r_text
        risks = risk_text

    elif rule_id == "mutable-default":
        mut_res = _fix_mutable_default(lines, original_content, line_num)
        if mut_res:
            mod_lines, orig_s, sugg_s, r_text, risk_text = mut_res
            suggested_full_content = "\n".join(mod_lines) + ("\n" if original_content.endswith("\n") else "")
            orig_snippet = orig_s
            suggested_snippet = sugg_s
            reason = r_text
            risks = risk_text
        else:
            return FixProposal(
                file_path=file_rel,
                line_number=line_num,
                rule_id=rule_id,
                original_code=orig_snippet,
                suggested_code=None,
                reason="Could not determine safe function signature boundary for mutable default argument.",
                risks="Complex signature syntax requires manual review.",
                diff=None,
                can_auto_fix=False,
                manual_review_note="Manual review required: change default argument to None and initialize container inside function.",
                original_hash=original_hash,
                is_valid_syntax=True,
            )

    elif rule_id == "unused-import":
        imp_res = _fix_unused_import(lines, original_content, line_num, explanation, file_rel)
        if imp_res:
            mod_lines, orig_s, sugg_s, r_text, risk_text = imp_res
            suggested_full_content = "\n".join(mod_lines) + ("\n" if original_content.endswith("\n") else "")
            orig_snippet = orig_s
            suggested_snippet = sugg_s
            reason = r_text
            risks = risk_text
        else:
            return FixProposal(
                file_path=file_rel,
                line_number=line_num,
                rule_id=rule_id,
                original_code=orig_snippet,
                suggested_code=None,
                reason="Import removal is ambiguous or involves complex multi-symbol bindings.",
                risks="Manual review is required to avoid breaking sibling imports.",
                diff=None,
                can_auto_fix=False,
                manual_review_note="Manual review required: remove unused identifier from import statement.",
                original_hash=original_hash,
                is_valid_syntax=True,
            )

    else:
        # Unknown rule fallback
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=orig_snippet,
            suggested_code=None,
            reason=f"Automated fix is not implemented for rule '{rule_id}'.",
            risks="Manual inspection required.",
            diff=None,
            can_auto_fix=False,
            manual_review_note=f"Manual review required for diagnostic rule '{rule_id}'.",
            original_hash=original_hash,
            is_valid_syntax=True,
        )

    # 5. Validate syntax of proposed modified code
    is_valid_syntax = False
    diff: str | None = None

    if suggested_full_content is not None and suggested_full_content != original_content:
        try:
            ast.parse(suggested_full_content, filename=file_rel)
            is_valid_syntax = True
            diff = generate_unified_diff(original_content, suggested_full_content, file_rel)
        except SyntaxError:
            is_valid_syntax = False

    if not is_valid_syntax or diff is None:
        return FixProposal(
            file_path=file_rel,
            line_number=line_num,
            rule_id=rule_id,
            original_code=orig_snippet,
            suggested_code=suggested_snippet,
            reason=reason,
            risks=risks,
            diff=None,
            can_auto_fix=False,
            manual_review_note="Proposed fix failed syntax validation; manual review required.",
            original_hash=original_hash,
            is_valid_syntax=False,
            suggested_full_code=None,
        )

    return FixProposal(
        file_path=file_rel,
        line_number=line_num,
        rule_id=rule_id,
        original_code=orig_snippet,
        suggested_code=suggested_snippet,
        reason=reason,
        risks=risks,
        diff=diff,
        can_auto_fix=True,
        manual_review_note=None,
        original_hash=original_hash,
        is_valid_syntax=True,
        suggested_full_code=suggested_full_content,
    )


def generate_project_fix_proposals(
    project_root: str | Path,
    analysis_result_or_findings: dict[str, Any] | list[Any],
) -> list[FixProposal]:
    """Generate fix proposals for all findings in a project analysis result.

    Never modifies any original source code files.
    """
    findings_list: list[Any] = []
    if isinstance(analysis_result_or_findings, dict):
        findings_list = analysis_result_or_findings.get("findings", [])
    elif isinstance(analysis_result_or_findings, list):
        findings_list = analysis_result_or_findings

    proposals: list[FixProposal] = []
    for f in findings_list:
        proposal = generate_fix_proposal(f, project_root)
        proposals.append(proposal)

    return proposals


def apply_fix(
    proposal: FixProposal,
    project_root: str | Path,
    *,
    confirm: bool = False,
    create_backup: bool = True,
) -> dict[str, Any]:
    """Apply a proposed fix to the target file with confirmation and backup safeguards.

    Parameters:
        proposal: The FixProposal to apply.
        project_root: Root directory of the project.
        confirm: User confirmation flag. Must be True to apply.
        create_backup: Whether to create a .bak copy before modifying.

    Returns:
        Result dictionary indicating success, backup location, or error.
    """
    if not confirm:
        return {
            "success": False,
            "error": "Operation rejected: explicit user confirmation is required (confirm=True).",
        }

    if not proposal.can_auto_fix or not proposal.suggested_full_code:
        return {
            "success": False,
            "error": "Cannot automatically apply fix: manual review is required for this finding.",
            "manual_review_note": proposal.manual_review_note,
        }

    full_path = _safe_resolve_path(project_root, proposal.file_path)
    if not full_path:
        return {
            "success": False,
            "error": f"Security error: file path escapes project root: {proposal.file_path}",
        }

    if not full_path.exists() or not full_path.is_file():
        return {
            "success": False,
            "error": f"Target file does not exist: {proposal.file_path}",
        }

    # Stale file validation
    try:
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            current_content = f.read()
    except Exception as exc:
        return {
            "success": False,
            "error": f"Failed reading file before applying fix: {exc}",
        }

    current_hash = _hash_content(current_content)
    if current_hash != proposal.original_hash:
        return {
            "success": False,
            "error": "Stale proposal: target file has been modified on disk since the fix proposal was generated.",
        }

    # Syntax validation of proposed content
    try:
        ast.parse(proposal.suggested_full_code, filename=proposal.file_path)
    except SyntaxError as syn_err:
        return {
            "success": False,
            "error": f"Safety validation failed: proposed code has a syntax error ({syn_err.msg}).",
        }

    # Create backup with integrity verification
    backup_path: Path | None = None
    if create_backup:
        backup_path = full_path.with_suffix(full_path.suffix + ".bak")
        try:
            with open(backup_path, "w", encoding="utf-8") as f:
                f.write(current_content)
                f.flush()
                os.fsync(f.fileno())

            # Verify backup integrity
            with open(backup_path, "r", encoding="utf-8") as f:
                backup_read = f.read()
            if _hash_content(backup_read) != current_hash:
                if backup_path.exists():
                    backup_path.unlink()
                return {
                    "success": False,
                    "error": "Backup integrity verification failed: written backup did not match source hash.",
                }
        except Exception as exc:
            if backup_path and backup_path.exists():
                try:
                    backup_path.unlink()
                except Exception:
                    pass
            return {
                "success": False,
                "error": f"Failed creating verified backup file: {exc}",
            }

    # Atomic write via temporary file in same directory
    temp_path = full_path.with_name(f".{full_path.name}.tmp_{os.getpid()}")
    try:
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(proposal.suggested_full_code)
            f.flush()
            os.fsync(f.fileno())

        # Atomic replacement
        os.replace(temp_path, full_path)
    except Exception as exc:
        # Failure recovery
        if temp_path.exists():
            try:
                temp_path.unlink()
            except Exception:
                pass
        # If target file was corrupted or modified, recover from verified backup
        if backup_path and backup_path.exists():
            try:
                with open(backup_path, "r", encoding="utf-8") as f:
                    recovery_content = f.read()
                with open(full_path, "w", encoding="utf-8") as f:
                    f.write(recovery_content)
            except Exception:
                pass
        return {
            "success": False,
            "error": f"Failed writing modified code to file: {exc}",
        }

    return {
        "success": True,
        "file_path": proposal.file_path,
        "backup_path": str(backup_path) if backup_path else None,
        "message": f"Fix successfully applied to {proposal.file_path}.",
    }


def rollback_fix(
    proposal: FixProposal | str,
    project_root: str | Path,
    backup_path: str | Path | None = None,
) -> dict[str, Any]:
    """Roll back an applied fix by restoring the original file from its backup copy."""
    file_rel = proposal.file_path if isinstance(proposal, FixProposal) else str(proposal).strip()
    full_path = _safe_resolve_path(project_root, file_rel)
    if not full_path:
        return {
            "success": False,
            "error": f"Security error: target file path escapes project root: {file_rel}",
        }

    b_path = Path(backup_path).resolve() if backup_path else full_path.with_suffix(full_path.suffix + ".bak")

    if not b_path.exists() or not b_path.is_file():
        return {
            "success": False,
            "error": f"Backup file not found: {b_path.name}",
        }

    temp_path = full_path.with_name(f".{full_path.name}.tmp_rollback_{os.getpid()}")
    try:
        with open(b_path, "r", encoding="utf-8") as f:
            backup_content = f.read()

        # Atomic restore via temporary file
        with open(temp_path, "w", encoding="utf-8") as f:
            f.write(backup_content)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_path, full_path)

        # Remove backup file only after successful atomic replacement
        b_path.unlink()
    except Exception as exc:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except Exception:
                pass
        return {
            "success": False,
            "error": f"Failed rolling back from backup: {exc}",
        }

    return {
        "success": True,
        "file_path": file_rel,
        "message": f"Successfully rolled back {file_rel} from backup.",
    }
