"""TraceLens AI - Integration Tests for Sample Bugs Library.

Verifies all five demonstration bug cases in `sample_bugs/` against the real
TraceLens AI diagnostic pipeline (`backend.main.diagnose_defect`), ensuring
accurate exception parsing, precise source-code context retrieval, AI boundary
mocking, JSON serializability, and resilience during AI failures.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from backend.ai_analyzer import RootCauseResponseSchema
from backend.main import diagnose_defect


class TestSampleBugsIntegration(unittest.TestCase):
    """Integration test suite for the sample bugs demonstration library."""

    @classmethod
    def setUpClass(cls):
        """Locate project repository root and verify sample_bugs directory exists."""
        cls.repo_root = Path(__file__).resolve().parent.parent
        cls.sample_dir = cls.repo_root / "sample_bugs"
        if not cls.sample_dir.exists() or not cls.sample_dir.is_dir():
            raise RuntimeError(f"Sample bugs directory not found at: {cls.sample_dir}")

    def setUp(self):
        """Prepare reusable mock Gemini client and structured response."""
        self.mock_client = MagicMock()
        self.mock_response = MagicMock()
        self.mock_response.parsed = RootCauseResponseSchema(
            root_cause="Mocked AI root cause for demonstration bug.",
            explanation="Mocked AI detailed technical explanation.",
            suggested_fix="Mocked AI recommended remediation code.",
            confidence="high",
            evidence=["Mocked stack trace evidence"],
            limitations=[],
        )
        self.mock_client.models.generate_content.return_value = self.mock_response

    def _load_traceback(self, relative_path: str) -> str:
        """Read and return traceback text without executing any source files."""
        tb_path = self.repo_root / relative_path
        self.assertTrue(tb_path.is_file(), f"Traceback file missing: {tb_path}")
        return tb_path.read_text(encoding="utf-8")

    def test_01_zero_division_pipeline(self):
        """Verify 01_zero_division against the real diagnostic pipeline."""
        tb_text = self._load_traceback("sample_bugs/01_zero_division/traceback.txt")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=self.mock_client,
            )

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["defect"]["exception_type"], "ZeroDivisionError")
        self.assertEqual(report["defect"]["exception_message"], "division by zero")
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/01_zero_division/calculate_average.py",
        )
        self.assertEqual(report["defect"]["line_number"], 8)
        self.assertEqual(report["defect"]["function_name"], "calculate_average")

        # Context retrieval
        source_context = report["investigation"]["source_context"]
        self.assertIsNotNone(source_context)
        self.assertTrue(source_context["success"])
        self.assertIn("return total / count", source_context["code_snippet"])
        self.assertEqual(source_context["target_line"], 8)

        # AI analysis
        self.assertTrue(report["ai_analysis"]["success"])
        self.mock_client.models.generate_content.assert_called_once()

        # JSON serializability
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("ZeroDivisionError", serialized)

    def test_02_key_error_pipeline(self):
        """Verify 02_key_error against the real diagnostic pipeline."""
        tb_text = self._load_traceback("sample_bugs/02_key_error/traceback.txt")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=self.mock_client,
            )

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["defect"]["exception_type"], "KeyError")
        self.assertEqual(report["defect"]["exception_message"], "'email'")
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/02_key_error/user_profile.py",
        )
        self.assertEqual(report["defect"]["line_number"], 6)
        self.assertEqual(report["defect"]["function_name"], "get_user_email")

        # Context retrieval
        source_context = report["investigation"]["source_context"]
        self.assertIsNotNone(source_context)
        self.assertTrue(source_context["success"])
        self.assertIn('user_data["email"]', source_context["code_snippet"])
        self.assertEqual(source_context["target_line"], 6)

        # AI analysis and serialization
        self.assertTrue(report["ai_analysis"]["success"])
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("KeyError", serialized)

    def test_03_file_not_found_pipeline(self):
        """Verify 03_file_not_found against the real diagnostic pipeline."""
        tb_text = self._load_traceback("sample_bugs/03_file_not_found/traceback.txt")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=self.mock_client,
            )

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["defect"]["exception_type"], "FileNotFoundError")
        self.assertIn("config/production_settings.json", report["defect"]["exception_message"])
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/03_file_not_found/load_config.py",
        )
        self.assertEqual(report["defect"]["line_number"], 9)
        self.assertEqual(report["defect"]["function_name"], "load_settings")

        # Context retrieval
        source_context = report["investigation"]["source_context"]
        self.assertIsNotNone(source_context)
        self.assertTrue(source_context["success"])
        self.assertIn('open(path, "r", encoding="utf-8")', source_context["code_snippet"])
        self.assertEqual(source_context["target_line"], 9)

        # AI analysis and serialization
        self.assertTrue(report["ai_analysis"]["success"])
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("FileNotFoundError", serialized)

    def test_04_index_error_pipeline(self):
        """Verify 04_index_error against the real diagnostic pipeline."""
        tb_text = self._load_traceback("sample_bugs/04_index_error/traceback.txt")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=self.mock_client,
            )

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["defect"]["exception_type"], "IndexError")
        self.assertEqual(report["defect"]["exception_message"], "list index out of range")
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/04_index_error/queue_manager.py",
        )
        self.assertEqual(report["defect"]["line_number"], 7)
        self.assertEqual(report["defect"]["function_name"], "get_first_and_last_items")

        # Context retrieval
        source_context = report["investigation"]["source_context"]
        self.assertIsNotNone(source_context)
        self.assertTrue(source_context["success"])
        self.assertIn("second_item = items[1]", source_context["code_snippet"])
        self.assertEqual(source_context["target_line"], 7)

        # AI analysis and serialization
        self.assertTrue(report["ai_analysis"]["success"])
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("IndexError", serialized)

    def test_05_type_error_pipeline(self):
        """Verify 05_type_error against the real diagnostic pipeline."""
        tb_text = self._load_traceback("sample_bugs/05_type_error/traceback.txt")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=self.mock_client,
            )

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["defect"]["exception_type"], "TypeError")
        self.assertIn("unsupported operand type(s)", report["defect"]["exception_message"])
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/05_type_error/format_price.py",
        )
        self.assertEqual(report["defect"]["line_number"], 6)
        self.assertEqual(report["defect"]["function_name"], "calculate_total_price")

        # Context retrieval
        source_context = report["investigation"]["source_context"]
        self.assertIsNotNone(source_context)
        self.assertTrue(source_context["success"])
        self.assertIn("total = price + tax_rate_str", source_context["code_snippet"])
        self.assertEqual(source_context["target_line"], 6)

        # AI analysis and serialization
        self.assertTrue(report["ai_analysis"]["success"])
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("TypeError", serialized)

    def test_ai_failure_preserves_sample_static_investigation(self):
        """Verify that an AI failure preserves static investigation for sample bugs."""
        tb_text = self._load_traceback("sample_bugs/01_zero_division/traceback.txt")

        # Configure mock AI client to raise an exception simulating API failure
        failing_client = MagicMock()
        failing_client.models.generate_content.side_effect = RuntimeError(
            "Gemini API simulated network timeout (503 Service Unavailable)"
        )

        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-api-key"}):
            report = diagnose_defect(
                tb_text,
                project_root=self.repo_root,
                client=failing_client,
            )

        # Pipeline status transitions to partial when AI fails
        self.assertEqual(report["status"], "partial")

        # Static defect and investigation data must remain fully preserved
        self.assertEqual(report["defect"]["exception_type"], "ZeroDivisionError")
        self.assertEqual(
            report["defect"]["file_name"],
            "sample_bugs/01_zero_division/calculate_average.py",
        )
        self.assertEqual(report["defect"]["line_number"], 8)
        self.assertEqual(report["defect"]["function_name"], "calculate_average")

        # Source code context is still present and valid
        self.assertEqual(report["investigation"]["status"], "success")
        self.assertIsNotNone(report["investigation"]["source_context"])
        self.assertIn(
            "return total / count",
            report["investigation"]["source_context"]["code_snippet"],
        )

        # AI failure is reported gracefully
        self.assertFalse(report["ai_analysis"]["success"])
        self.assertIn("network timeout", report["ai_analysis"]["error"])
        self.assertTrue(any("API failure" in lim for lim in report["all_limitations"]))

        # Report remains fully JSON-serializable despite failure
        serialized = json.dumps(report)
        self.assertIsInstance(serialized, str)
        self.assertIn("ZeroDivisionError", serialized)


if __name__ == "__main__":
    unittest.main()
