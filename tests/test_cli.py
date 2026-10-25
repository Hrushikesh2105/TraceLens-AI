"""TraceLens AI - Unit Tests for Command Line Interface.

Tests argument parsing, traceback ingestion from files and stdin, JSON/text
formatting, error handling, exit codes, and secret protection using mocks.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from backend.cli import main, _format_text_report


class TestCli(unittest.TestCase):
    """Test suite for backend.cli.main."""

    def setUp(self):
        """Create a temporary directory with test source and traceback files."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root_path = Path(self.temp_dir.name).resolve()

        # Create sample source file
        self.src_file = self.root_path / "app.py"
        self.src_file.write_text("def run():\n    return 10 / 0\n", encoding="utf-8")

        # Create sample traceback file
        self.tb_file = self.root_path / "traceback.txt"
        self.tb_content = (
            "Traceback (most recent call last):\n"
            '  File "app.py", line 2, in run\n'
            "    return 10 / 0\n"
            "ZeroDivisionError: division by zero\n"
        )
        self.tb_file.write_text(self.tb_content, encoding="utf-8")

        # Mock successful diagnostic report
        self.mock_success_report = {
            "status": "success",
            "summary": "ZeroDivisionError: division by zero in app.py:2 (run)",
            "defect": {
                "exception_type": "ZeroDivisionError",
                "exception_message": "division by zero",
                "file_name": "app.py",
                "line_number": 2,
                "function_name": "run",
            },
            "investigation": {
                "status": "success",
                "source_context": {
                    "success": True,
                    "formatted_snippet": ">   2 |     return 10 / 0",
                    "code_snippet": "    return 10 / 0",
                },
                "frames": [{"file_name": "app.py", "line_number": 2, "function_name": "run"}],
                "limitations": [],
            },
            "ai_analysis": {
                "success": True,
                "root_cause": "Division by zero on line 2.",
                "explanation": "Constant 10 is divided by zero literal.",
                "suggested_fix": "Change divisor to a non-zero value.",
                "confidence": "high",
                "evidence": ["Line 2: return 10 / 0"],
                "limitations": [],
                "error": None,
            },
            "all_limitations": [],
        }

    def tearDown(self):
        """Clean up temporary directory."""
        self.temp_dir.cleanup()

    # 1. File input with text format
    @patch("backend.cli.diagnose_defect")
    def test_file_input_text_format(self, mock_diagnose):
        """Verify reading traceback from a file and outputting human-readable text."""
        mock_diagnose.return_value = self.mock_success_report

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.tb_file),
                    "--root",
                    str(self.root_path),
                    "--format",
                    "text",
                ]
            )

        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("TraceLens AI - Diagnostic Report", output)
        self.assertIn("Status  : SUCCESS", output)
        self.assertIn("ZeroDivisionError: division by zero", output)
        self.assertIn("Division by zero on line 2.", output)
        mock_diagnose.assert_called_once()

    # 2. Standard-input input with JSON format
    @patch("backend.cli.diagnose_defect")
    def test_stdin_input_json_format(self, mock_diagnose):
        """Verify reading traceback from stdin and outputting valid JSON."""
        mock_diagnose.return_value = self.mock_success_report

        stdin_mock = io.StringIO(self.tb_content)
        stdin_mock.isatty = lambda: False
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with patch("sys.stdin", stdin_mock), patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            exit_code = main(
                [
                    "--root",
                    str(self.root_path),
                    "--format",
                    "json",
                ]
            )

        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        parsed_json = json.loads(output)
        self.assertEqual(parsed_json["status"], "success")
        self.assertEqual(parsed_json["defect"]["exception_type"], "ZeroDivisionError")

    # 3. Missing traceback input errors
    def test_missing_traceback_input(self):
        """Verify error and exit code 1 when no traceback is provided."""
        stdin_mock = io.StringIO("")
        stdin_mock.isatty = lambda: True
        stderr_buf = io.StringIO()

        with patch("sys.stdin", stdin_mock), patch("sys.stderr", stderr_buf):
            exit_code = main(["--root", str(self.root_path)])

        self.assertEqual(exit_code, 1)
        self.assertIn("No traceback input provided", stderr_buf.getvalue())

    # 4. Non-existent traceback file
    def test_nonexistent_traceback_file(self):
        """Verify error and exit code 1 when the specified file does not exist."""
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.root_path / "nonexistent.log"),
                    "--root",
                    str(self.root_path),
                ]
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("Traceback file not found", stderr_buf.getvalue())

    # 5. Non-existent project root
    def test_nonexistent_project_root(self):
        """Verify error and exit code 1 when project root does not exist."""
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.tb_file),
                    "--root",
                    str(self.root_path / "nonexistent_dir"),
                ]
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("Project root does not exist", stderr_buf.getvalue())

    # 6. Invalid negative window size
    def test_negative_window_size(self):
        """Verify error and exit code 2 when negative window size is provided."""
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.tb_file),
                    "--root",
                    str(self.root_path),
                    "--window-size",
                    "-1",
                ]
            )
        self.assertEqual(exit_code, 2)
        self.assertIn("--window-size must be a non-negative integer", stderr_buf.getvalue())

    # 7. Pipeline failure exit code
    @patch("backend.cli.diagnose_defect")
    def test_pipeline_failure_exit_code(self, mock_diagnose):
        """Verify exit code 1 when pipeline returns status='failed'."""
        mock_diagnose.return_value = {
            "status": "failed",
            "summary": "Investigation failed: invalid input",
            "defect": {},
            "investigation": {"status": "failed"},
            "ai_analysis": {"success": False, "error": "Skipped"},
            "all_limitations": ["Could not parse traceback."],
        }
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.tb_file),
                    "--root",
                    str(self.root_path),
                ]
            )
        self.assertEqual(exit_code, 1)
        self.assertIn("Status  : FAILED", stdout_buf.getvalue())

    # 8. Missing Gemini credentials preserves static results with exit code 0
    @patch("backend.cli.diagnose_defect")
    def test_missing_credentials_partial_status(self, mock_diagnose):
        """Verify partial status (e.g. missing API key) outputs static findings and exits with 0."""
        mock_diagnose.return_value = {
            "status": "partial",
            "summary": "ZeroDivisionError in app.py:2",
            "defect": {
                "exception_type": "ZeroDivisionError",
                "exception_message": "division by zero",
                "file_name": "app.py",
                "line_number": 2,
            },
            "investigation": {
                "status": "success",
                "source_context": {"success": True, "formatted_snippet": "> 2 | return 10 / 0"},
            },
            "ai_analysis": {
                "success": False,
                "error": "GEMINI_API_KEY environment variable is not set.",
            },
            "all_limitations": ["Missing GEMINI_API_KEY environment variable."],
        }
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            exit_code = main(
                [
                    "--file",
                    str(self.tb_file),
                    "--root",
                    str(self.root_path),
                ]
            )
        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("Status  : PARTIAL", output)
        self.assertIn("AI Analysis Unavailable: GEMINI_API_KEY", output)
        self.assertIn("Missing GEMINI_API_KEY", output)

    # 9. Secret leakage protection
    @patch("backend.cli.diagnose_defect")
    def test_secret_leakage_protection(self, mock_diagnose):
        """Verify API keys are never leaked in CLI stdout or stderr."""
        secret_key = "AIzaSySuperSecretApiKeyNeverLeak12345"
        mock_diagnose.return_value = self.mock_success_report

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with patch.dict(os.environ, {"GEMINI_API_KEY": secret_key}):
            with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
                exit_code = main(
                    [
                        "--file",
                        str(self.tb_file),
                        "--root",
                        str(self.root_path),
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertNotIn(secret_key, stdout_buf.getvalue())
        self.assertNotIn(secret_key, stderr_buf.getvalue())

    # 10. Direct script invocation (python backend/cli.py --help)
    def test_direct_script_invocation_help(self):
        """Verify python backend/cli.py --help succeeds without PYTHONPATH set."""
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "backend/cli.py", "--help"],
            cwd=str(Path(__file__).resolve().parent.parent),
            env=clean_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("tracelens", proc.stdout)
        self.assertIn("--file", proc.stdout)
        self.assertIn("--root", proc.stdout)

    # 11. Module invocation (python -m backend.cli --help)
    def test_module_invocation_help(self):
        """Verify python -m backend.cli --help succeeds."""
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "-m", "backend.cli", "--help"],
            cwd=str(Path(__file__).resolve().parent.parent),
            env=clean_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("tracelens", proc.stdout)
        self.assertIn("--file", proc.stdout)
        self.assertIn("--root", proc.stdout)

    # 12. Demo mode text output without GEMINI_API_KEY
    def test_demo_mode_text_output(self):
        """Verify --demo produces SUCCESS status, formatted mock AI, and static findings without API key."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with patch.dict(os.environ, {}, clear=True):
            with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
                exit_code = main(
                    [
                        "--file",
                        str(self.tb_file),
                        "--root",
                        str(self.root_path),
                        "--format",
                        "text",
                        "--demo",
                    ]
                )

        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        self.assertIn("Status  : SUCCESS", output)
        self.assertIn("MODE: DEMO / MOCK ANALYSIS", output)
        self.assertIn("[DEMO / MOCK]", output)
        self.assertIn("ZeroDivisionError: division by zero", output)
        self.assertIn("app.py:2", output)
        self.assertIn(">    2 |     return 10 / 0", output)
        self.assertIn("Demonstration mode active", output)

    # 13. Demo mode JSON output without GEMINI_API_KEY
    def test_demo_mode_json_output(self):
        """Verify --demo produces valid JSON report with is_mock=True without API key."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with patch.dict(os.environ, {}, clear=True):
            with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
                exit_code = main(
                    [
                        "--file",
                        str(self.tb_file),
                        "--root",
                        str(self.root_path),
                        "--format",
                        "json",
                        "--demo",
                    ]
                )

        self.assertEqual(exit_code, 0)
        output = stdout_buf.getvalue()
        data = json.loads(output)
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["defect"]["exception_type"], "ZeroDivisionError")
        self.assertEqual(data["defect"]["line_number"], 2)
        self.assertTrue(data["ai_analysis"]["success"])
        self.assertTrue(data["ai_analysis"]["is_mock"])
        self.assertIn("[DEMO / MOCK]", data["ai_analysis"]["root_cause"])
        self.assertTrue(any("Demonstration mode active" in lim for lim in data["all_limitations"]))

    # 14. Demo mode makes zero network or client calls
    @patch("google.genai.Client")
    def test_demo_mode_makes_no_network_calls(self, mock_client_cls):
        """Verify --demo never initializes or calls genai.Client."""
        stdout_buf = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with patch("sys.stdout", stdout_buf):
                exit_code = main(
                    [
                        "--file",
                        str(self.tb_file),
                        "--root",
                        str(self.root_path),
                        "--demo",
                    ]
                )
        self.assertEqual(exit_code, 0)
        mock_client_cls.assert_not_called()

    # 15. Omitting --demo preserves offline partial behavior
    def test_omitted_demo_preserves_offline_partial_behavior(self):
        """Verify omitting --demo without API key preserves PARTIAL status and reports missing key."""
        stdout_buf = io.StringIO()
        with patch.dict(os.environ, {}, clear=True):
            with patch("sys.stdout", stdout_buf):
                exit_code = main(
                    [
                        "--file",
                        str(self.tb_file),
                        "--root",
                        str(self.root_path),
                        "--format",
                        "json",
                    ]
                )
        self.assertEqual(exit_code, 0)
        data = json.loads(stdout_buf.getvalue())
        self.assertEqual(data["status"], "partial")
        self.assertFalse(data["ai_analysis"]["success"])
        self.assertFalse(data["ai_analysis"]["is_mock"])
        self.assertIn("GEMINI_API_KEY", data["ai_analysis"]["error"])


if __name__ == "__main__":
    unittest.main()
