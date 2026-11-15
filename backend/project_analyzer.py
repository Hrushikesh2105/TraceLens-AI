"""TraceLens AI - Multi-File AST Scanner & Project Relationship Explorer.

Provides static code inspection and architectural relationship mapping for
student Python projects using Python's standard library `ast` module.
Never imports or executes analyzed source code.

Features:
- Recursive Python file discovery (respects .gitignore and ignore directories)
- Resilience to syntax errors in individual files without crashing the scan
- Student-focused anti-pattern rules:
  * Unused imports
  * Mutable default arguments (list, dict, set)
  * Bare except blocks
  * Literal comparisons using 'is' or 'is not'
  * Scope-aware undefined variables
  * Identical self-comparisons (x == x)
  * Unreachable code statements
- Static import dependency graph resolution (handling absolute and relative imports)
- Circular dependency cycle detection via depth-first search
- Deterministic, JSON-compatible diagnostic reporting
"""

from __future__ import annotations

import ast
import builtins
from dataclasses import asdict, dataclass
import os
from pathlib import Path
from typing import Any

# Ignored directories that should never be traversed
_IGNORE_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".tox",
        ".nox",
        "build",
        "dist",
        "node_modules",
        ".idea",
        ".vscode",
    }
)

# Standard built-in identifiers that are always defined in Python
_BUILTIN_NAMES: frozenset[str] = frozenset(
    set(dir(builtins))
    | {
        "__name__",
        "__file__",
        "__doc__",
        "__path__",
        "__package__",
        "__spec__",
        "__all__",
        "__annotations__",
        "__builtins__",
        "__debug__",
    }
)


@dataclass(frozen=True)
class StaticFinding:
    """Represents a static code defect or anti-pattern finding."""

    file_name: str
    line_number: int | None
    column: int | None
    rule_id: str
    category: str
    severity: str    # "error" | "warning"
    certainty: str   # "definite" | "possible"
    explanation: str
    code_evidence: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to dictionary format."""
        return asdict(self)


def _get_line_evidence(lines: list[str], line_num: int | None) -> str | None:
    """Safely extract source line text for code evidence."""
    if line_num is None or not (1 <= line_num <= len(lines)):
        return None
    return lines[line_num - 1].strip()


class _ScopeVisitor(ast.NodeVisitor):
    """AST visitor that tracks scopes and detects undefined variables."""

    def __init__(self, file_name: str, lines: list[str]) -> None:
        self.file_name = file_name
        self.lines = lines
        self.findings: list[StaticFinding] = []
        # Stack of scopes. Each scope is a dict with 'defined' (set) and 'global_declared' (set)
        self.scopes: list[dict[str, set[str]]] = [{"defined": set(_BUILTIN_NAMES), "global_declared": set()}]
        self.has_wildcard_import = False

    def _current_scope(self) -> dict[str, set[str]]:
        return self.scopes[-1]

    def _is_defined(self, name: str) -> bool:
        """Check if a name is defined in any active enclosing scope."""
        if name in _BUILTIN_NAMES:
            return True
        for scope in reversed(self.scopes):
            if name in scope["defined"]:
                return True
        return False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name.split(".")[0]
            self._current_scope()["defined"].add(name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                self.has_wildcard_import = True
            else:
                name = alias.asname or alias.name
                self._current_scope()["defined"].add(name)
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self._current_scope()["global_declared"].add(name)
            # Add to top-level module scope if not present
            self.scopes[0]["defined"].add(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        for name in node.names:
            self._current_scope()["global_declared"].add(name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Function name is defined in current scope
        self._current_scope()["defined"].add(node.name)

        # Create new function scope
        func_scope: dict[str, set[str]] = {"defined": set(), "global_declared": set()}
        # Add parameter names
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            func_scope["defined"].add(arg.arg)
        if node.args.vararg:
            func_scope["defined"].add(node.args.vararg.arg)
        if node.args.kwarg:
            func_scope["defined"].add(node.args.kwarg.arg)

        # Visit decorators and default values in outer scope
        for d in node.decorator_list:
            self.visit(d)
        for def_val in node.args.defaults + [d for d in node.args.kw_defaults if d]:
            self.visit(def_val)

        # Enter function body with new scope
        self.scopes.append(func_scope)
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for def_val in node.args.defaults + [d for d in node.args.kw_defaults if d]:
            self.visit(def_val)

        lambda_scope: dict[str, set[str]] = {"defined": set(), "global_declared": set()}
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            lambda_scope["defined"].add(arg.arg)
        if node.args.vararg:
            lambda_scope["defined"].add(node.args.vararg.arg)
        if node.args.kwarg:
            lambda_scope["defined"].add(node.args.kwarg.arg)

        self.scopes.append(lambda_scope)
        self.visit(node.body)
        self.scopes.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._current_scope()["defined"].add(node.name)
        for base in node.bases:
            self.visit(base)
        for d in node.decorator_list:
            self.visit(d)

        # Class body has its own namespace
        class_scope: dict[str, set[str]] = {"defined": set(), "global_declared": set()}
        self.scopes.append(class_scope)
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def _visit_comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
    ) -> None:
        comp_scope: dict[str, set[str]] = {"defined": set(), "global_declared": set()}
        for i, gen in enumerate(node.generators):
            if i == 0:
                self.visit(gen.iter)
                self.scopes.append(comp_scope)
            else:
                self.visit(gen.iter)
            self.visit(gen.target)
            for if_clause in gen.ifs:
                self.visit(if_clause)

        if not node.generators:
            self.scopes.append(comp_scope)

        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)

        self.scopes.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self.visit(node.target)
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit_For(node)  # type: ignore[arg-type]

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type:
            self.visit(node.type)
        if node.name:
            self._current_scope()["defined"].add(node.name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self.visit(node.target)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self._current_scope()["defined"].add(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self._current_scope()["defined"].add(node.name)
        self.generic_visit(node)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self._current_scope()["defined"].add(node.rest)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store):
            if node.id in self._current_scope()["global_declared"]:
                self.scopes[0]["defined"].add(node.id)
            else:
                self._current_scope()["defined"].add(node.id)
        elif isinstance(node.ctx, ast.Load):
            if not self._is_defined(node.id):
                certainty = "possible" if self.has_wildcard_import else "definite"
                self.findings.append(
                    StaticFinding(
                        file_name=self.file_name,
                        line_number=node.lineno,
                        column=node.col_offset,
                        rule_id="undefined-variable",
                        category="Scope & Name Resolution",
                        severity="error",
                        certainty=certainty,
                        explanation=f"Variable '{node.id}' is used but not defined in local, enclosing, global, or built-in scope.",
                        code_evidence=_get_line_evidence(self.lines, node.lineno),
                    )
                )


def _scan_unused_imports(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Identify imports that are never loaded or referenced in the module."""
    # Re-exports in __init__.py are common and expected
    if Path(file_name).name == "__init__.py":
        return []

    imported_names: dict[str, tuple[int, int | None]] = {}  # name -> (lineno, col_offset)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bind_name = alias.asname or alias.name.split(".")[0]
                imported_names[bind_name] = (node.lineno, node.col_offset)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name != "*":
                    bind_name = alias.asname or alias.name
                    imported_names[bind_name] = (node.lineno, node.col_offset)

    if not imported_names:
        return []

    # Collect all Name and Attribute loads in the file, and names exported via __all__
    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used_names.add(node.value.id)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                used_names.add(elt.value)

    findings: list[StaticFinding] = []
    for name, (lineno, col) in imported_names.items():
        if name not in used_names:
            findings.append(
                StaticFinding(
                    file_name=file_name,
                    line_number=lineno,
                    column=col,
                    rule_id="unused-import",
                    category="Imports & Dependencies",
                    severity="warning",
                    certainty="possible",
                    explanation=f"Imported name '{name}' is never referenced in this file.",
                    code_evidence=_get_line_evidence(lines, lineno),
                )
            )

    return findings


def _scan_mutable_defaults(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Detect functions defined with mutable default argument objects (list, dict, set)."""
    findings: list[StaticFinding] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = node.args.defaults + [d for d in node.args.kw_defaults if d]
            for default in defaults:
                is_mutable = False
                desc = "mutable container"
                if isinstance(default, (ast.List, ast.ListComp)):
                    is_mutable = True
                    desc = "list"
                elif isinstance(default, (ast.Dict, ast.DictComp)):
                    is_mutable = True
                    desc = "dict"
                elif isinstance(default, (ast.Set, ast.SetComp)):
                    is_mutable = True
                    desc = "set"
                elif isinstance(default, ast.Call):
                    if isinstance(default.func, ast.Name) and default.func.id in ("list", "dict", "set"):
                        is_mutable = True
                        desc = f"{default.func.id}()"

                if is_mutable:
                    findings.append(
                        StaticFinding(
                            file_name=file_name,
                            line_number=default.lineno,
                            column=default.col_offset,
                            rule_id="mutable-default",
                            category="Function Definitions",
                            severity="warning",
                            certainty="definite",
                            explanation=(
                                f"Function '{node.name}' uses a mutable default argument ({desc}). "
                                "Mutable defaults are evaluated once and shared across all calls. Use None instead."
                            ),
                            code_evidence=_get_line_evidence(lines, default.lineno),
                        )
                    )

    return findings


def _scan_bare_excepts(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Detect bare 'except:' clauses that catch SystemExit and KeyboardInterrupt."""
    findings: list[StaticFinding] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    StaticFinding(
                        file_name=file_name,
                        line_number=node.lineno,
                        column=node.col_offset,
                        rule_id="bare-except",
                        category="Exception Handling",
                        severity="warning",
                        certainty="definite",
                        explanation="Bare 'except:' catches all exceptions, including KeyboardInterrupt and SystemExit. Catch 'Exception' instead.",
                        code_evidence=_get_line_evidence(lines, node.lineno),
                    )
                )

    return findings


def _scan_is_literal_comparisons(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Detect 'is' or 'is not' comparisons against literal numbers, strings, or containers."""
    findings: list[StaticFinding] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op, comparator in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Is, ast.IsNot)):
                    # Check both left and right sides
                    for expr in (node.left, comparator):
                        if isinstance(expr, ast.Constant) and expr.value not in (None, True, False, ...):
                            findings.append(
                                StaticFinding(
                                    file_name=file_name,
                                    line_number=node.lineno,
                                    column=node.col_offset,
                                    rule_id="is-literal",
                                    category="Expressions & Comparisons",
                                    severity="warning",
                                    certainty="definite",
                                    explanation=(
                                        f"Comparison with '{'is' if isinstance(op, ast.Is) else 'is not'}' on literal {repr(expr.value)} "
                                        "checks identity instead of value equality. Use '==' or '!=' instead."
                                    ),
                                    code_evidence=_get_line_evidence(lines, node.lineno),
                                )
                            )
                            break
                        elif isinstance(expr, (ast.List, ast.Dict, ast.Set)):
                            findings.append(
                                StaticFinding(
                                    file_name=file_name,
                                    line_number=node.lineno,
                                    column=node.col_offset,
                                    rule_id="is-literal",
                                    category="Expressions & Comparisons",
                                    severity="warning",
                                    certainty="definite",
                                    explanation="Comparing container literal using 'is' checks object identity instead of equality. Use '==' or '!=' instead.",
                                    code_evidence=_get_line_evidence(lines, node.lineno),
                                )
                            )
                            break

    return findings


def _scan_identical_comparisons(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Detect redundant self-comparisons like x == x or a != a."""
    findings: list[StaticFinding] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.comparators) == 1:
            left = node.left
            right = node.comparators[0]
            if isinstance(left, ast.Name) and isinstance(right, ast.Name) and left.id == right.id:
                findings.append(
                    StaticFinding(
                        file_name=file_name,
                        line_number=node.lineno,
                        column=node.col_offset,
                        rule_id="identical-comparison",
                        category="Logic & Control Flow",
                        severity="warning",
                        certainty="definite",
                        explanation=f"Comparing variable '{left.id}' to itself is redundant and usually indicates a logic error or typo.",
                        code_evidence=_get_line_evidence(lines, node.lineno),
                    )
                )

    return findings


def _scan_unreachable_code(tree: ast.AST, file_name: str, lines: list[str]) -> list[StaticFinding]:
    """Detect dead statements directly following unconditional return, raise, break, or continue."""
    findings: list[StaticFinding] = []

    def check_statement_list(stmts: list[ast.stmt]) -> None:
        for idx, stmt in enumerate(stmts[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                dead_stmt = stmts[idx + 1]
                findings.append(
                    StaticFinding(
                        file_name=file_name,
                        line_number=dead_stmt.lineno,
                        column=dead_stmt.col_offset,
                        rule_id="unreachable-code",
                        category="Logic & Control Flow",
                        severity="warning",
                        certainty="definite",
                        explanation="Statement directly follows unconditional return, raise, break, or continue and cannot be reached.",
                        code_evidence=_get_line_evidence(lines, dead_stmt.lineno),
                    )
                )
                break

    for node in ast.walk(tree):
        if hasattr(node, "body") and isinstance(node.body, list):
            check_statement_list(node.body)
        if hasattr(node, "orelse") and isinstance(node.orelse, list):
            check_statement_list(node.orelse)

    return findings


def _build_import_graph(
    project_files: list[str],
    file_trees: dict[str, ast.AST],
) -> tuple[dict[str, list[str]], list[list[str]]]:
    """Construct an import dependency graph and identify circular import cycles."""
    # Map normalized module dot-names to relative file paths
    # e.g., "utils.math" -> "utils/math.py", "app" -> "app.py"
    module_to_file: dict[str, str] = {}
    for rel_path in project_files:
        norm = rel_path.replace("\\", "/")
        path_obj = Path(norm)
        parts = list(path_obj.parts)
        if parts[-1].endswith(".py"):
            parts[-1] = parts[-1][:-3]
        if parts[-1] == "__init__":
            parts.pop()
        dot_name = ".".join(parts)
        if dot_name:
            module_to_file[dot_name] = norm

    graph: dict[str, list[str]] = {f: [] for f in project_files}

    for current_file, tree in file_trees.items():
        curr_dir_parts = list(Path(current_file).parent.parts)
        if curr_dir_parts == ["."] or not curr_dir_parts:
            curr_dir_parts = []

        dependencies: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    # Look up exact name or top-level module
                    target = module_to_file.get(alias.name)
                    if target and target != current_file:
                        dependencies.add(target)
            elif isinstance(node, ast.ImportFrom):
                target_module = node.module or ""
                if node.level > 0:
                    # Relative import
                    # level 1 = current dir, level 2 = parent dir, etc.
                    steps_up = node.level - 1
                    base_parts = curr_dir_parts[: len(curr_dir_parts) - steps_up] if steps_up <= len(curr_dir_parts) else []
                    if target_module:
                        full_mod = ".".join(base_parts + target_module.split("."))
                    else:
                        full_mod = ".".join(base_parts)
                else:
                    full_mod = target_module

                # Check module itself
                target = module_to_file.get(full_mod)
                if target and target != current_file:
                    dependencies.add(target)

                # Also check imported member names (e.g. from utils import math)
                for alias in node.names:
                    member_mod = f"{full_mod}.{alias.name}" if full_mod else alias.name
                    target_member = module_to_file.get(member_mod)
                    if target_member and target_member != current_file:
                        dependencies.add(target_member)

        graph[current_file] = sorted(dependencies)

    # Detect circular import cycles using DFS (3-color cycle detection)
    circular_cycles: list[list[str]] = []
    visited: dict[str, int] = {f: 0 for f in project_files}  # 0: unvisited, 1: visiting, 2: visited
    path_stack: list[str] = []

    def dfs(node: str) -> None:
        visited[node] = 1
        path_stack.append(node)

        for neighbor in graph.get(node, []):
            if visited.get(neighbor) == 1:
                # Cycle detected!
                cycle_start_idx = path_stack.index(neighbor)
                cycle = path_stack[cycle_start_idx:] + [neighbor]
                # Avoid recording duplicate rotations of the same cycle
                normalized_cycle = cycle[:-1]
                min_node = min(normalized_cycle)
                rot_idx = normalized_cycle.index(min_node)
                rotated = normalized_cycle[rot_idx:] + normalized_cycle[:rot_idx] + [min_node]
                if rotated not in circular_cycles:
                    circular_cycles.append(rotated)
            elif visited.get(neighbor) == 0:
                dfs(neighbor)

        path_stack.pop()
        visited[node] = 2

    for f in project_files:
        if visited[f] == 0:
            dfs(f)

    return graph, circular_cycles


def analyze_project(
    project_root: str | Path,
    *,
    custom_excluded_patterns: set[str] | list[str] | None = None,
) -> dict[str, Any]:
    """Perform comprehensive multi-file AST static analysis on a project directory.

    Parameters:
        project_root: Root directory of the project to inspect.
        custom_excluded_patterns: Optional list of additional folder/file patterns to exclude.

    Returns:
        Structured JSON-compatible dictionary:
        {
            "success": bool,
            "project_root": str,
            "total_files_scanned": int,
            "files": list[str],
            "syntax_errors": list[dict[str, Any]],
            "findings": list[dict[str, Any]],
            "import_graph": dict[str, list[str]],
            "circular_imports": list[list[str]],
            "summary": {
                "errors_count": int,
                "warnings_count": int,
                "definite_count": int,
                "possible_count": int,
            },
            "error": str | None,
        }
    """
    empty_result: dict[str, Any] = {
        "success": False,
        "project_root": str(project_root) if project_root else "",
        "total_files_scanned": 0,
        "files": [],
        "syntax_errors": [],
        "findings": [],
        "import_graph": {},
        "circular_imports": [],
        "summary": {
            "errors_count": 0,
            "warnings_count": 0,
            "definite_count": 0,
            "possible_count": 0,
        },
        "error": None,
    }

    if not project_root:
        empty_result["error"] = "Project root must not be empty or None."
        return empty_result

    root_path = Path(project_root).resolve()
    if not root_path.exists() or not root_path.is_dir():
        empty_result["error"] = f"Project root does not exist or is not a directory: {project_root}"
        return empty_result

    empty_result["project_root"] = str(root_path)

    # Step 1: Discover all Python files, skipping ignored directories
    discovered_files: list[str] = []
    for current_dir, dirs, files in os.walk(root_path):
        # Prune ignored directories in-place
        dirs[:] = [
            d for d in dirs
            if d.lower() not in _IGNORE_DIRECTORIES and not d.startswith(".")
        ]

        for file_name in files:
            if file_name.endswith(".py"):
                full_path = Path(current_dir) / file_name
                rel_path = str(full_path.relative_to(root_path)).replace("\\", "/")
                # Check custom excluded patterns
                if custom_excluded_patterns:
                    lower_rel = rel_path.lower()
                    if any(pat.lower() in lower_rel for pat in custom_excluded_patterns):
                        continue
                discovered_files.append(rel_path)

    discovered_files.sort()
    empty_result["files"] = discovered_files
    empty_result["total_files_scanned"] = len(discovered_files)

    syntax_errors: list[dict[str, Any]] = []
    all_findings: list[StaticFinding] = []
    file_trees: dict[str, ast.AST] = {}

    # Step 2: Parse AST and execute static checkers
    for rel_path in discovered_files:
        full_path = root_path / rel_path
        try:
            with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                source_code = f.read()
            lines = source_code.splitlines()
        except Exception as exc:
            syntax_errors.append(
                {
                    "file_name": rel_path,
                    "line_number": None,
                    "column": None,
                    "message": f"Unable to read file: {exc}",
                }
            )
            continue

        try:
            tree = ast.parse(source_code, filename=rel_path)
            file_trees[rel_path] = tree
        except SyntaxError as syn_err:
            syntax_errors.append(
                {
                    "file_name": rel_path,
                    "line_number": syn_err.lineno,
                    "column": syn_err.offset,
                    "message": f"Syntax error: {syn_err.msg}",
                    "code_evidence": syn_err.text.strip() if syn_err.text else None,
                }
            )
            continue

        # Execute rule checks
        scope_visitor = _ScopeVisitor(rel_path, lines)
        scope_visitor.visit(tree)
        all_findings.extend(scope_visitor.findings)

        all_findings.extend(_scan_unused_imports(tree, rel_path, lines))
        all_findings.extend(_scan_mutable_defaults(tree, rel_path, lines))
        all_findings.extend(_scan_bare_excepts(tree, rel_path, lines))
        all_findings.extend(_scan_is_literal_comparisons(tree, rel_path, lines))
        all_findings.extend(_scan_identical_comparisons(tree, rel_path, lines))
        all_findings.extend(_scan_unreachable_code(tree, rel_path, lines))

    # Step 3: Build import dependency graph and detect cycles
    graph, circular_imports = _build_import_graph(discovered_files, file_trees)

    # Sort findings deterministically by file, line number, rule
    all_findings.sort(key=lambda f: (f.file_name, f.line_number or 0, f.column or 0, f.rule_id))

    errors_count = sum(1 for f in all_findings if f.severity == "error") + len(syntax_errors)
    warnings_count = sum(1 for f in all_findings if f.severity == "warning")
    definite_count = sum(1 for f in all_findings if f.certainty == "definite") + len(syntax_errors)
    possible_count = sum(1 for f in all_findings if f.certainty == "possible")

    empty_result["success"] = True
    empty_result["syntax_errors"] = syntax_errors
    empty_result["findings"] = [f.to_dict() for f in all_findings]
    empty_result["import_graph"] = graph
    empty_result["circular_imports"] = circular_imports
    empty_result["summary"] = {
        "errors_count": errors_count,
        "warnings_count": warnings_count,
        "definite_count": definite_count,
        "possible_count": possible_count,
    }
    empty_result["error"] = None

    return empty_result
