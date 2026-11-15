"""TraceLens AI - Unit and Integration Tests for Project Analyzer (Stage 2).

Verifies:
- Detection of student anti-patterns:
  * Unused imports (with __init__.py and __all__ exceptions)
  * Mutable default arguments (list, dict, set constructors and literals)
  * Bare except clauses
  * Identity comparison on literals ('is' / 'is not' with numbers, strings, containers)
  * Scope-aware undefined variables (with builtins, functions, comprehensions, lambdas, wildcard import downgrading)
  * Identical self-comparisons (x == x)
  * Unreachable code directly following return, raise, break, continue
- Static import dependency graph resolution (standard, package, and relative imports)
- Circular import cycle detection via 3-color DFS
- Directory traversal with ignore lists (.git, .venv, __pycache__)
- Resilience to syntax errors in individual files without crashing the whole scan
- Zero execution guarantee: never executes or imports analyzed source code
- Deterministic, JSON-compatible diagnostic reporting
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from backend.project_analyzer import (
    StaticFinding,
    analyze_project,
)


class TestProjectAnalyzerRules(unittest.TestCase):
    """Test AST static checking rules on specific code snippets."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _analyze_code(self, filename: str, code: str) -> dict:
        """Helper to write code to a file and run analyze_project."""
        file_path = Path(self.temp_dir) / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(code, encoding="utf-8")
        return analyze_project(self.temp_dir)

    def test_unused_import_detection(self):
        """Verify detection of unused imports, excluding __init__.py and __all__."""
        code = (
            "import os\n"
            "import sys\n"
            "from math import sqrt, pi\n"
            "\n"
            "print(sys.version)\n"
            "result = sqrt(16)\n"
        )
        res = self._analyze_code("main.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "unused-import"]
        unused_names = {f["explanation"] for f in rule_findings}

        self.assertTrue(any("Imported name 'os' is never referenced" in msg for msg in unused_names))
        self.assertTrue(any("Imported name 'pi' is never referenced" in msg for msg in unused_names))
        self.assertFalse(any("sys" in msg for msg in unused_names))
        self.assertFalse(any("sqrt" in msg for msg in unused_names))

        for f in rule_findings:
            self.assertEqual(f["severity"], "warning")
            self.assertEqual(f["certainty"], "possible")

    def test_unused_import_ignored_in_init_file(self):
        """Verify re-exports in __init__.py are not flagged as unused."""
        code = "from .models import User\nfrom .service import UserService\n"
        res = self._analyze_code("__init__.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "unused-import"]
        self.assertEqual(len(rule_findings), 0)

    def test_unused_import_exported_in_all(self):
        """Verify imports listed in __all__ are recognized as used."""
        code = (
            "from math import sin\n"
            "from math import cos\n"
            "__all__ = ['sin']\n"
        )
        res = self._analyze_code("export_test.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "unused-import"]
        self.assertEqual(len(rule_findings), 1)
        self.assertIn("cos", rule_findings[0]["explanation"])

    def test_mutable_default_arguments(self):
        """Verify detection of mutable defaults: list, dict, set literals and calls."""
        code = (
            "def fn_list(a, b=[]):\n"
            "    b.append(a)\n"
            "\n"
            "def fn_dict(a, mapping={}):\n"
            "    mapping[a] = True\n"
            "\n"
            "def fn_set(a, seen=set()):\n"
            "    seen.add(a)\n"
            "\n"
            "def fn_call(a, items=list()):\n"
            "    pass\n"
            "\n"
            "def fn_safe(a, items=None, limit=10, name='guest'):\n"
            "    if items is None:\n"
            "        items = []\n"
        )
        res = self._analyze_code("defaults.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "mutable-default"]
        self.assertEqual(len(rule_findings), 4)

        for f in rule_findings:
            self.assertEqual(f["severity"], "warning")
            self.assertEqual(f["certainty"], "definite")
            self.assertIn("mutable default argument", f["explanation"])

    def test_bare_except_clauses(self):
        """Verify bare 'except:' is detected while specific excepts are ignored."""
        code = (
            "try:\n"
            "    risky_operation()\n"
            "except:\n"
            "    pass\n"
            "\n"
            "try:\n"
            "    risky_operation()\n"
            "except Exception:\n"
            "    pass\n"
            "\n"
            "try:\n"
            "    risky_operation()\n"
            "except (ValueError, TypeError):\n"
            "    pass\n"
        )
        res = self._analyze_code("excepts.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "bare-except"]
        self.assertEqual(len(rule_findings), 1)
        self.assertEqual(rule_findings[0]["line_number"], 3)
        self.assertEqual(rule_findings[0]["severity"], "warning")
        self.assertEqual(rule_findings[0]["certainty"], "definite")
        self.assertIn("Bare 'except:'", rule_findings[0]["explanation"])

    def test_literal_comparisons_with_is(self):
        """Verify 'is' / 'is not' with literals is flagged, but 'is None' is allowed."""
        code = (
            "x = 10\n"
            "if x is 10:\n"
            "    pass\n"
            "if x is not 'hello':\n"
            "    pass\n"
            "if x is [1, 2]:\n"
            "    pass\n"
            "if x is None:\n"
            "    pass\n"
            "if x is True:\n"
            "    pass\n"
            "if x is False:\n"
            "    pass\n"
        )
        res = self._analyze_code("identity.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "is-literal"]
        self.assertEqual(len(rule_findings), 3)

        lines_flagged = [f["line_number"] for f in rule_findings]
        self.assertIn(2, lines_flagged)
        self.assertIn(4, lines_flagged)
        self.assertIn(6, lines_flagged)

        for f in rule_findings:
            self.assertEqual(f["severity"], "warning")
            self.assertEqual(f["certainty"], "definite")

    def test_scope_aware_undefined_variables(self):
        """Verify scope-aware undefined variable detection across functions and closures."""
        code = (
            "import sys\n"
            "\n"
            "global_var = 100\n"
            "\n"
            "def outer_fn(param1, *args, **kwargs):\n"
            "    local_var = param1 + len(args)\n"
            "    def inner_fn():\n"
            "        return local_var + global_var + sys.api_version\n"
            "    return inner_fn()\n"
            "\n"
            "def buggy_fn():\n"
            "    return missing_identifier * 2\n"
        )
        res = self._analyze_code("scope.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "undefined-variable"]
        self.assertEqual(len(rule_findings), 1)
        self.assertEqual(rule_findings[0]["line_number"], 12)
        self.assertIn("missing_identifier", rule_findings[0]["explanation"])
        self.assertEqual(rule_findings[0]["severity"], "error")
        self.assertEqual(rule_findings[0]["certainty"], "definite")

    def test_undefined_variable_downgraded_by_wildcard_import(self):
        """Verify undefined variable certainty is 'possible' when wildcard import is present."""
        code = (
            "from math import *\n"
            "value = unknown_function(10)\n"
        )
        res = self._analyze_code("wildcard.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "undefined-variable"]
        self.assertEqual(len(rule_findings), 1)
        self.assertEqual(rule_findings[0]["certainty"], "possible")

    def test_comprehensions_and_lambdas_scope(self):
        """Verify list/dict comprehensions, lambdas, and exception handlers do not cause false positives."""
        code = (
            "items = [1, 2, 3]\n"
            "squares = [x * x for x in items if x > 1]\n"
            "mapping = {str(k): k for k in items}\n"
            "generator = (g * 2 for g in items)\n"
            "mult = lambda a, b: a * b\n"
            "try:\n"
            "    pass\n"
            "except ValueError as err:\n"
            "    print(err)\n"
        )
        res = self._analyze_code("comprehensions.py", code)
        self.assertTrue(res["success"])
        undefined_findings = [f for f in res["findings"] if f["rule_id"] == "undefined-variable"]
        self.assertEqual(len(undefined_findings), 0)

    def test_identical_self_comparisons(self):
        """Verify detection of self-comparisons like x == x and a != a."""
        code = (
            "x = 5\n"
            "if x == x:\n"
            "    pass\n"
            "if x != x:\n"
            "    pass\n"
            "y = 10\n"
            "if x == y:\n"
            "    pass\n"
        )
        res = self._analyze_code("identical.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "identical-comparison"]
        self.assertEqual(len(rule_findings), 2)
        lines = [f["line_number"] for f in rule_findings]
        self.assertIn(2, lines)
        self.assertIn(4, lines)

    def test_unreachable_code_detection(self):
        """Verify dead statements following unconditional flow terminators are detected."""
        code = (
            "def check_return(x):\n"
            "    return x * 2\n"
            "    print('Never reached')\n"
            "\n"
            "def check_raise():\n"
            "    raise ValueError('Fail')\n"
            "    cleanup()\n"
            "\n"
            "def check_loop():\n"
            "    while True:\n"
            "        break\n"
            "        print('Unreachable in loop')\n"
            "\n"
            "def check_valid_if(cond):\n"
            "    if cond:\n"
            "        return 1\n"
            "    return 2\n"
        )
        res = self._analyze_code("unreachable.py", code)
        self.assertTrue(res["success"])
        rule_findings = [f for f in res["findings"] if f["rule_id"] == "unreachable-code"]
        self.assertEqual(len(rule_findings), 3)
        lines = [f["line_number"] for f in rule_findings]
        self.assertIn(3, lines)
        self.assertIn(7, lines)
        self.assertIn(12, lines)
        # Verify valid if statement is NOT flagged
        self.assertNotIn(17, lines)


class TestProjectAnalyzerGraph(unittest.TestCase):
    """Test import dependency graph and circular dependency detection."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_files(self, files: dict[str, str]) -> None:
        for rel_path, content in files.items():
            full_path = Path(self.temp_dir) / rel_path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_text(content, encoding="utf-8")

    def test_import_dependency_graph_resolution(self):
        """Verify building the static dependency graph across multiple files."""
        self._write_files(
            {
                "main.py": "import utils.math_ops\nfrom models.user import User\n",
                "utils/__init__.py": "",
                "utils/math_ops.py": "def add(a, b): return a + b\n",
                "models/__init__.py": "",
                "models/user.py": "class User: pass\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        graph = res["import_graph"]

        self.assertIn("utils/math_ops.py", graph.get("main.py", []))
        self.assertIn("models/user.py", graph.get("main.py", []))
        self.assertEqual(res["circular_imports"], [])

    def test_relative_import_resolution(self):
        """Verify relative imports within packages."""
        self._write_files(
            {
                "pkg/__init__.py": "",
                "pkg/alpha.py": "from .beta import value\n",
                "pkg/beta.py": "value = 42\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        graph = res["import_graph"]

        self.assertIn("pkg/beta.py", graph.get("pkg/alpha.py", []))

    def test_circular_imports_two_nodes(self):
        """Verify detection of 2-node circular import cycle: a <-> b."""
        self._write_files(
            {
                "service_a.py": "import service_b\n",
                "service_b.py": "import service_a\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        cycles = res["circular_imports"]
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0], ["service_a.py", "service_b.py", "service_a.py"])

    def test_circular_imports_three_nodes(self):
        """Verify detection of 3-node circular import cycle: a -> b -> c -> a."""
        self._write_files(
            {
                "mod_a.py": "import mod_b\n",
                "mod_b.py": "import mod_c\n",
                "mod_c.py": "import mod_a\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        cycles = res["circular_imports"]
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0], ["mod_a.py", "mod_b.py", "mod_c.py", "mod_a.py"])

    def test_no_circular_imports_in_dag(self):
        """Verify acyclic dependency graph returns empty circular imports."""
        self._write_files(
            {
                "entry.py": "import logic\n",
                "logic.py": "import data\n",
                "data.py": "PI = 3.14\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        self.assertEqual(res["circular_imports"], [])


class TestProjectAnalyzerProjectScan(unittest.TestCase):
    """Test project-level scanner behavior, ignore lists, error handling, and security."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_files(self, files: dict[str, str]) -> None:
        for rel_path, content in files.items():
            full_path = Path(self.temp_dir) / rel_path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_text(content, encoding="utf-8")

    def test_syntax_error_resilience(self):
        """Verify syntax errors in one file do not crash scan of remaining valid files."""
        self._write_files(
            {
                "valid.py": "def add(x, y): return x + y\n",
                "broken.py": "def broken_syntax(\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        self.assertEqual(res["total_files_scanned"], 2)
        self.assertEqual(len(res["syntax_errors"]), 1)
        self.assertEqual(res["syntax_errors"][0]["file_name"], "broken.py")
        self.assertIn("Syntax error", res["syntax_errors"][0]["message"])
        self.assertIn("valid.py", res["files"])

    def test_directory_pruning(self):
        """Verify .git, .venv, and __pycache__ folders and their files are ignored."""
        self._write_files(
            {
                "app.py": "x = 1\n",
                ".git/hooks/pre-commit.py": "x = 1\n",
                ".venv/lib/site.py": "x = 1\n",
                "__pycache__/app.cpython-311.py": "x = 1\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        self.assertEqual(res["total_files_scanned"], 1)
        self.assertEqual(res["files"], ["app.py"])

    def test_zero_execution_guarantee(self):
        """Verify static analysis does not execute harmful code side effects."""
        harmful_code = (
            "import sys\n"
            "raise RuntimeError('MALICIOUS PAYLOAD EXECUTED')\n"
        )
        self._write_files({"exploit.py": harmful_code})

        # Should complete cleanly without raising the RuntimeError
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        self.assertEqual(res["total_files_scanned"], 1)

    def test_invalid_project_root_paths(self):
        """Verify handling of invalid, empty, or non-existent directories."""
        res_empty = analyze_project("")
        self.assertFalse(res_empty["success"])
        self.assertIn("must not be empty", res_empty["error"])

        res_none = analyze_project(None)  # type: ignore[arg-type]
        self.assertFalse(res_none["success"])
        self.assertIn("must not be empty", res_none["error"])

        res_missing = analyze_project("C:/non_existent_folder_xyz_12345")
        self.assertFalse(res_missing["success"])
        self.assertIn("does not exist", res_missing["error"])

    def test_json_serializability(self):
        """Verify diagnostic report is strictly JSON serializable."""
        self._write_files(
            {
                "main.py": "import os\ndef f(x=[]): pass\n",
            }
        )
        res = analyze_project(self.temp_dir)
        self.assertTrue(res["success"])
        # json.dumps must succeed without error
        json_output = json.dumps(res, indent=2)
        self.assertIsInstance(json_output, str)
        parsed = json.loads(json_output)
        self.assertEqual(parsed["summary"]["warnings_count"], 2)


if __name__ == "__main__":
    unittest.main()
