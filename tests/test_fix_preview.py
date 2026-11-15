"""TraceLens AI - Unit and Integration Tests for Smart Fix Preview (Stage 4).

Verifies:
- Safe fix proposals for supported findings:
  * mutable-default
  * bare-except
  * is-literal
  * identical-comparison
  * unused-import (standalone and multi-item)
- Manual review enforcement without automated fixes for:
  * undefined-variable
  * unreachable-code
- Unified diff generation using difflib.
- Syntax validation via AST parsing before proposing or applying.
- Stale-file detection via SHA-256 content hashing.
- Path traversal protection (preventing operations outside project root).
- Read-only preview: ensures original files are never altered during preview.
- Explicit confirmation required to apply fixes.
- Automatic backup creation (.bak) and rollback restoration.
- Zero code execution guarantee.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from backend.fix_preview import (
    FixProposal,
    apply_fix,
    generate_fix_proposal,
    generate_project_fix_proposals,
    generate_unified_diff,
    rollback_fix,
)
from backend.project_analyzer import StaticFinding, analyze_project


class TestFixPreviewSupportedRules(unittest.TestCase):
    """Test generating fix proposals across supported rule types."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_file(self, rel_path: str, content: str) -> Path:
        p = Path(self.temp_dir) / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_fix_bare_except(self):
        """Verify proposal for bare except: replaces with except Exception:."""
        code = (
            "try:\n"
            "    val = int('abc')\n"
            "except:\n"
            "    val = 0\n"
        )
        self._write_file("app.py", code)
        finding = {
            "file_name": "app.py",
            "line_number": 3,
            "rule_id": "bare-except",
            "explanation": "Bare except used",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertTrue(proposal.can_auto_fix)
        self.assertTrue(proposal.is_valid_syntax)
        self.assertIn("except Exception:", proposal.suggested_code)
        self.assertIsNotNone(proposal.diff)
        self.assertIn("+except Exception:", proposal.diff)
        self.assertIn("-except:", proposal.diff)
        self.assertTrue(bool(proposal.reason))
        self.assertTrue(bool(proposal.risks))
        # Verify explicit behavioral change explanation
        self.assertIn("KeyboardInterrupt", proposal.reason)
        self.assertIn("SystemExit", proposal.reason)
        self.assertIn("GeneratorExit", proposal.reason)

    def test_fix_is_literal(self):
        """Verify proposal for 'is' / 'is not' with literals replaces with '==' / '!='."""
        code = (
            "score = 100\n"
            "if score is 100:\n"
            "    print('Century')\n"
            "if score is not 'text':\n"
            "    print('Valid')\n"
        )
        self._write_file("scores.py", code)

        f1 = {
            "file_name": "scores.py",
            "line_number": 2,
            "rule_id": "is-literal",
        }
        p1 = generate_fix_proposal(f1, self.temp_dir)
        self.assertTrue(p1.can_auto_fix)
        self.assertIn("score == 100", p1.suggested_code)
        self.assertIn("==", p1.diff)

        f2 = {
            "file_name": "scores.py",
            "line_number": 4,
            "rule_id": "is-literal",
        }
        p2 = generate_fix_proposal(f2, self.temp_dir)
        self.assertTrue(p2.can_auto_fix)
        self.assertIn("score != 'text'", p2.suggested_code)

    def test_fix_mutable_default(self):
        """Verify proposal for mutable default argument replaces default with None and initializes container."""
        code = (
            "def add_item(item, items=[]):\n"
            "    items.append(item)\n"
            "    return items\n"
        )
        self._write_file("collector.py", code)
        finding = {
            "file_name": "collector.py",
            "line_number": 1,
            "rule_id": "mutable-default",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertTrue(proposal.can_auto_fix)
        self.assertTrue(proposal.is_valid_syntax)
        self.assertIn("items=None", proposal.suggested_code)
        self.assertIn("if items is None:", proposal.diff)
        self.assertIn("items = []", proposal.diff)

    def test_fix_unused_import_standalone(self):
        """Verify proposal for unused standalone import line removes the line."""
        code = (
            "import os\n"
            "import sys\n"
            "print(sys.version)\n"
        )
        self._write_file("main.py", code)
        finding = {
            "file_name": "main.py",
            "line_number": 1,
            "rule_id": "unused-import",
            "explanation": "Imported name 'os' is never referenced in this file.",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertTrue(proposal.can_auto_fix)
        self.assertTrue(proposal.is_valid_syntax)
        self.assertIn("-import os", proposal.diff)

    def test_fix_unused_import_multi_item(self):
        """Verify proposal for unused identifier in multi-item import trims the symbol."""
        code = (
            "from math import sqrt, pi\n"
            "print(sqrt(9))\n"
        )
        self._write_file("calc.py", code)
        finding = {
            "file_name": "calc.py",
            "line_number": 1,
            "rule_id": "unused-import",
            "explanation": "Imported name 'pi' is never referenced in this file.",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertTrue(proposal.can_auto_fix)
        self.assertTrue(proposal.is_valid_syntax)
        self.assertIn("+from math import sqrt", proposal.diff)


class TestFixPreviewManualReviewEnforcement(unittest.TestCase):
    """Test that ambiguous finding types enforce manual review and reject automated fixes."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_file(self, rel_path: str, content: str) -> Path:
        p = Path(self.temp_dir) / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_undefined_variable_requires_manual_review(self):
        """Verify undefined-variable cannot be auto-fixed and explains why."""
        code = (
            "def calculate():\n"
            "    return mystery_variable * 2\n"
        )
        self._write_file("logic.py", code)
        finding = {
            "file_name": "logic.py",
            "line_number": 2,
            "rule_id": "undefined-variable",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertFalse(proposal.can_auto_fix)
        self.assertIsNone(proposal.suggested_code)
        self.assertIsNone(proposal.diff)
        self.assertIn("Manual review required", proposal.manual_review_note)
        self.assertIn("intent", proposal.reason.lower())

    def test_unreachable_code_requires_manual_review(self):
        """Verify unreachable-code cannot be auto-fixed and explains why."""
        code = (
            "def exit_early():\n"
            "    return True\n"
            "    cleanup_system()\n"
        )
        self._write_file("flow.py", code)
        finding = {
            "file_name": "flow.py",
            "line_number": 3,
            "rule_id": "unreachable-code",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertFalse(proposal.can_auto_fix)
        self.assertIsNone(proposal.suggested_code)
        self.assertIsNone(proposal.diff)
        self.assertIn("Manual review required", proposal.manual_review_note)
        self.assertIn("risk", proposal.risks.lower())

    def test_identical_comparison_requires_manual_review(self):
        """Verify identical-comparison is not auto-replaced with constants due to custom __eq__ and NaN."""
        code = (
            "x = 10\n"
            "if x == x:\n"
            "    print('Match')\n"
        )
        self._write_file("compare.py", code)
        finding = {
            "file_name": "compare.py",
            "line_number": 2,
            "rule_id": "identical-comparison",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)

        self.assertFalse(proposal.can_auto_fix)
        self.assertIsNone(proposal.suggested_code)
        self.assertIsNone(proposal.diff)
        self.assertIn("Manual review required", proposal.manual_review_note)
        self.assertIn("custom equality", proposal.reason.lower())
        self.assertIn("nan", proposal.reason.lower())


class TestFixPreviewSafetyAndValidation(unittest.TestCase):
    """Test safety constraints: read-only preview, path traversal, stale files, and confirmation."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_file(self, rel_path: str, content: str) -> Path:
        p = Path(self.temp_dir) / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_preview_is_strictly_read_only(self):
        """Verify that generating fix proposals never modifies project files."""
        code = "try:\n    pass\nexcept:\n    pass\n"
        p = self._write_file("service.py", code)

        finding = {
            "file_name": "service.py",
            "line_number": 3,
            "rule_id": "bare-except",
        }

        proposal = generate_fix_proposal(finding, self.temp_dir)
        self.assertTrue(proposal.can_auto_fix)

        # Confirm target file is 100% unchanged
        self.assertEqual(p.read_text(encoding="utf-8"), code)

    def test_path_traversal_protection(self):
        """Verify path traversal outside project root is rejected."""
        finding = {
            "file_name": "../outside_secret.py",
            "line_number": 1,
            "rule_id": "bare-except",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)
        self.assertFalse(proposal.can_auto_fix)
        self.assertIn("traversal", proposal.reason.lower())

    def test_stale_file_detection_prevents_apply(self):
        """Verify that modifying a file after generating a proposal blocks application."""
        code_v1 = "try:\n    pass\nexcept:\n    pass\n"
        p = self._write_file("worker.py", code_v1)

        finding = {
            "file_name": "worker.py",
            "line_number": 3,
            "rule_id": "bare-except",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)
        self.assertTrue(proposal.can_auto_fix)

        # File is modified externally before apply
        code_v2 = "try:\n    do_work()\nexcept:\n    pass\n"
        p.write_text(code_v2, encoding="utf-8")

        res = apply_fix(proposal, self.temp_dir, confirm=True)
        self.assertFalse(res["success"])
        self.assertIn("Stale proposal", res["error"])
        # File retains v2 content
        self.assertEqual(p.read_text(encoding="utf-8"), code_v2)

    def test_confirmation_required_to_apply(self):
        """Verify applying a fix without confirm=True is rejected."""
        code = "try:\n    pass\nexcept:\n    pass\n"
        p = self._write_file("task.py", code)

        finding = {
            "file_name": "task.py",
            "line_number": 3,
            "rule_id": "bare-except",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)

        # Without confirmation
        res = apply_fix(proposal, self.temp_dir, confirm=False)
        self.assertFalse(res["success"])
        self.assertIn("confirmation", res["error"])
        self.assertEqual(p.read_text(encoding="utf-8"), code)

    def test_unused_import_side_effects_and_reexports_safeguards(self):
        """Verify imports with comments, known side-effect modules, __init__.py, or __all__ are not auto-removed."""
        # Case A: Import with comment like # noqa or # keep
        p_comment = self._write_file("commented.py", "import os  # keep for side-effect\nprint('Running')\n")
        f_comment = {"file_name": "commented.py", "line_number": 1, "rule_id": "unused-import", "explanation": "Imported name 'os' is never referenced"}
        prop_comment = generate_fix_proposal(f_comment, self.temp_dir)
        self.assertFalse(prop_comment.can_auto_fix)

        # Case B: Known side-effect module (e.g. pytest)
        p_side = self._write_file("test_runner.py", "import pytest\nprint('Setup')\n")
        f_side = {"file_name": "test_runner.py", "line_number": 1, "rule_id": "unused-import", "explanation": "Imported name 'pytest' is never referenced"}
        prop_side = generate_fix_proposal(f_side, self.temp_dir)
        self.assertFalse(prop_side.can_auto_fix)

        # Case C: __init__.py re-export
        p_init = self._write_file("pkg/__init__.py", "from .models import User\n")
        f_init = {"file_name": "pkg/__init__.py", "line_number": 1, "rule_id": "unused-import", "explanation": "Imported name 'User' is never referenced"}
        prop_init = generate_fix_proposal(f_init, self.temp_dir)
        self.assertFalse(prop_init.can_auto_fix)

        # Case D: Module with __all__ re-exporting the symbol
        p_all = self._write_file("lib.py", "import math\n__all__ = ['math']\n")
        f_all = {"file_name": "lib.py", "line_number": 1, "rule_id": "unused-import", "explanation": "Imported name 'math' is never referenced"}
        prop_all = generate_fix_proposal(f_all, self.temp_dir)
        self.assertFalse(prop_all.can_auto_fix)

    def test_rejected_proposals_never_modify_files(self):
        """Verify that rejected proposals or apply failures leave original files completely untouched."""
        orig_code = "def foo():\n    return mystery_var * 2\n"
        p = self._write_file("target.py", orig_code)

        finding = {
            "file_name": "target.py",
            "line_number": 2,
            "rule_id": "undefined-variable",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)

        # Attempt to apply a manual-review finding
        res = apply_fix(proposal, self.temp_dir, confirm=True)
        self.assertFalse(res["success"])
        self.assertEqual(p.read_text(encoding="utf-8"), orig_code)


class TestFixPreviewApplyAndRollback(unittest.TestCase):
    """Test applying fixes, backup creation, and rollback restoration."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_file(self, rel_path: str, content: str) -> Path:
        p = Path(self.temp_dir) / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_apply_creates_backup_and_modifies_file(self):
        """Verify applying fix creates .bak and writes valid modified code."""
        orig_code = (
            "try:\n"
            "    val = int('5')\n"
            "except:\n"
            "    val = 0\n"
        )
        p = self._write_file("app.py", orig_code)

        finding = {
            "file_name": "app.py",
            "line_number": 3,
            "rule_id": "bare-except",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)

        res = apply_fix(proposal, self.temp_dir, confirm=True, create_backup=True)
        self.assertTrue(res["success"])

        # Target file has been updated
        modified_content = p.read_text(encoding="utf-8")
        self.assertIn("except Exception:", modified_content)

        # Backup file exists and has original content
        backup_path = Path(res["backup_path"])
        self.assertTrue(backup_path.exists())
        self.assertEqual(backup_path.read_text(encoding="utf-8"), orig_code)

    def test_rollback_restores_original_file(self):
        """Verify rollback restores original file and cleans up backup copy."""
        orig_code = "if x is 10:\n    pass\n"
        p = self._write_file("check.py", orig_code)

        finding = {
            "file_name": "check.py",
            "line_number": 1,
            "rule_id": "is-literal",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)

        apply_res = apply_fix(proposal, self.temp_dir, confirm=True, create_backup=True)
        self.assertTrue(apply_res["success"])
        self.assertIn("==", p.read_text(encoding="utf-8"))

        # Roll back
        rollback_res = rollback_fix(proposal, self.temp_dir)
        self.assertTrue(rollback_res["success"])

        # File is restored to original state
        self.assertEqual(p.read_text(encoding="utf-8"), orig_code)

        # Backup file has been removed
        backup_path = Path(apply_res["backup_path"])
        self.assertFalse(backup_path.exists())

    def test_generate_project_fix_proposals(self):
        """Verify generating proposals across all project findings from analyzer output."""
        self._write_file("a.py", "try:\n    pass\nexcept:\n    pass\n")
        self._write_file("b.py", "if x is 10:\n    pass\n")

        analysis = analyze_project(self.temp_dir)
        self.assertTrue(analysis["success"])

        proposals = generate_project_fix_proposals(self.temp_dir, analysis)
        self.assertGreaterEqual(len(proposals), 2)

        for prop in proposals:
            self.assertIsInstance(prop, FixProposal)
            json_dump = json.dumps(prop.to_dict())
            self.assertIsInstance(json_dump, str)

    def test_backup_integrity_and_write_failure_recovery(self):
        """Verify that write failure restores the original content from verified backup."""
        from unittest.mock import patch

        orig_code = "try:\n    pass\nexcept:\n    pass\n"
        p = self._write_file("worker_recover.py", orig_code)

        finding = {
            "file_name": "worker_recover.py",
            "line_number": 3,
            "rule_id": "bare-except",
        }
        proposal = generate_fix_proposal(finding, self.temp_dir)

        # Mock os.replace to simulate an atomic write failure
        with patch("os.replace", side_effect=OSError("Disk write simulated failure")):
            res = apply_fix(proposal, self.temp_dir, confirm=True, create_backup=True)
            self.assertFalse(res["success"])
            self.assertIn("Failed writing modified code", res["error"])

        # File was recovered and remains in original state
        self.assertEqual(p.read_text(encoding="utf-8"), orig_code)


if __name__ == "__main__":
    unittest.main()
