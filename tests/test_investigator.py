"""TraceLens AI - Unit Tests for Bug Investigator Component.

Tests end-to-end coordination between traceback analysis and source-code context
extraction, covering successful investigations, missing files, invalid inputs,
incomplete tracebacks, security restrictions, and integration behavior.
"""

from pathlib import Path
import tempfile
import unittest

from backend.investigator import investigate_bug, investigate


class TestInvestigator(unittest.TestCase):
    """Test suite for backend.investigator.investigate_bug."""

    def setUp(self):
        """Create a temporary project root with sample source files."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root_path = Path(self.temp_dir.name).resolve()

        # Create main app file
        self.app_file = self.root_path / "app.py"
        self.app_content = (
            "def calculate(divisor):\n"
            "    base = 100\n"
            "    factor = 2\n"
            "    # Critical computation\n"
            "    result = base / divisor\n"
            "    return result * factor\n"
        )
        self.app_file.write_text(self.app_content, encoding="utf-8")

        # Create helper module
        self.pkg_dir = self.root_path / "pkg"
        self.pkg_dir.mkdir()
        self.helper_file = self.pkg_dir / "helper.py"
        self.helper_file.write_text("def run():\n    return 42\n", encoding="utf-8")

    def tearDown(self):
        """Clean up the temporary directory."""
        self.temp_dir.cleanup()

    # 1. Successful investigation with relative path
    def test_successful_investigation_relative_path(self):
        tb = """Traceback (most recent call last):
  File "app.py", line 5, in calculate
    result = base / divisor
ZeroDivisionError: division by zero
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["exception_type"], "ZeroDivisionError")
        self.assertEqual(report["exception_message"], "division by zero")
        self.assertEqual(report["file_name"], "app.py")
        self.assertEqual(report["line_number"], 5)
        self.assertEqual(report["function_name"], "calculate")

        # Verify source context is populated
        self.assertIsNotNone(report["source_context"])
        ctx = report["source_context"]
        self.assertTrue(ctx["success"])
        self.assertEqual(ctx["target_line"], 5)
        self.assertIn("result = base / divisor", ctx["code_snippet"])
        self.assertIn(">    5 |     result = base / divisor", ctx["formatted_snippet"])

        # Verify frames and limitations
        self.assertEqual(len(report["frames"]), 1)
        self.assertEqual(report["limitations"], [])

    # 2. Successful investigation with absolute path
    def test_successful_investigation_absolute_path(self):
        abs_path = str(self.app_file)
        tb = f"""Traceback (most recent call last):
  File "{abs_path}", line 2, in calculate
    base = 100
ValueError: unexpected base
"""
        report = investigate(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "success")
        self.assertEqual(report["exception_type"], "ValueError")
        self.assertIsNotNone(report["source_context"])
        self.assertEqual(report["source_context"]["target_line"], 2)

    # 3. Missing source file
    def test_missing_source_file(self):
        tb = """Traceback (most recent call last):
  File "missing_service.py", line 42, in process
    start_service()
FileNotFoundError: configuration file missing
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["exception_type"], "FileNotFoundError")
        self.assertEqual(report["file_name"], "missing_service.py")
        self.assertEqual(report["line_number"], 42)
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("Could not retrieve source context" in lim for lim in report["limitations"]))

    # 4. Invalid inputs
    def test_invalid_traceback_inputs(self):
        for invalid_tb in [None, "", "   \n\t  ", 12345, ["traceback"]]:
            with self.subTest(tb=invalid_tb):
                report = investigate_bug(invalid_tb, project_root=self.root_path)
                self.assertEqual(report["status"], "failed")
                self.assertIsNone(report["exception_type"])
                self.assertIsNone(report["source_context"])
                self.assertTrue(len(report["limitations"]) > 0)

    def test_invalid_project_root(self):
        tb = """Traceback (most recent call last):
  File "app.py", line 1, in <module>
    import sys
"""
        # Empty root
        rep1 = investigate_bug(tb, project_root="")
        self.assertEqual(rep1["status"], "failed")

        # Nonexistent root
        nonexistent = self.root_path / "nonexistent_directory"
        rep2 = investigate_bug(tb, project_root=nonexistent)
        self.assertEqual(rep2["status"], "failed")
        self.assertTrue(any("Project root does not exist" in lim for lim in rep2["limitations"]))

    # 5. Incomplete tracebacks: Standalone exception without frames
    def test_standalone_exception_without_frames(self):
        raw_error = "ZeroDivisionError: division by zero"
        report = investigate_bug(raw_error, project_root=self.root_path)

        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["exception_type"], "ZeroDivisionError")
        self.assertEqual(report["exception_message"], "division by zero")
        self.assertIsNone(report["file_name"])
        self.assertIsNone(report["line_number"])
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("No file and line number available" in lim for lim in report["limitations"]))

    # 6. Incomplete tracebacks: Frames without exception line
    def test_frames_without_exception_line(self):
        tb = """Traceback (most recent call last):
  File "app.py", line 3, in calculate
    factor = 2
Process finished unexpectedly
"""
        report = investigate_bug(tb, project_root=self.root_path)

        # Traceback parsed and file found, but exception was missing
        self.assertIsNone(report["exception_type"])
        self.assertEqual(report["file_name"], "app.py")
        self.assertEqual(report["line_number"], 3)
        self.assertIsNotNone(report["source_context"])
        self.assertTrue(any("no final exception type was identified" in lim for lim in report["limitations"]))

    # 7. Random text that is not a traceback
    def test_random_text_not_a_traceback(self):
        log_text = "[INFO] 2026-10-25 14:00:00 Application is running smoothly."
        report = investigate_bug(log_text, project_root=self.root_path)

        self.assertEqual(report["status"], "failed")
        self.assertIsNone(report["exception_type"])
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("No valid Python traceback" in lim for lim in report["limitations"]))

    # 8. Virtual execution frame (<stdin>, <string>)
    def test_virtual_execution_frame(self):
        tb = """Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
ZeroDivisionError: division by zero
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["exception_type"], "ZeroDivisionError")
        self.assertEqual(report["file_name"], "<stdin>")
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("dynamic/virtual frame" in lim for lim in report["limitations"]))

    # 9. Path traversal in traceback
    def test_path_traversal_in_traceback(self):
        tb = """Traceback (most recent call last):
  File "../../outside_module.py", line 10, in run
    do_something()
PermissionError: access denied
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["exception_type"], "PermissionError")
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("Path traversal forbidden" in lim for lim in report["limitations"]))

    # 10. Sensitive file in traceback
    def test_sensitive_file_in_traceback(self):
        env_file = self.root_path / ".env"
        env_file.write_text("SECRET=123\n", encoding="utf-8")

        tb = """Traceback (most recent call last):
  File ".env", line 1, in <module>
ValueError: invalid syntax in configuration
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["exception_type"], "ValueError")
        self.assertIsNone(report["source_context"])
        self.assertTrue(any("Access to sensitive or excluded file is forbidden" in lim for lim in report["limitations"]))

    # 11. Multi-frame integration
    def test_multi_frame_integration(self):
        tb = """Traceback (most recent call last):
  File "pkg/helper.py", line 2, in run
    return calculate(0)
  File "app.py", line 5, in calculate
    result = base / divisor
ZeroDivisionError: division by zero
"""
        report = investigate_bug(tb, project_root=self.root_path)

        self.assertEqual(report["status"], "success")
        self.assertEqual(len(report["frames"]), 2)

        # Deepest frame is the site of the crash
        self.assertEqual(report["file_name"], "app.py")
        self.assertEqual(report["line_number"], 5)
        self.assertEqual(report["function_name"], "calculate")

        # Source context should be extracted from deepest frame
        self.assertIsNotNone(report["source_context"])
        self.assertIn("app.py", report["source_context"]["file_path"])
        self.assertEqual(report["source_context"]["target_line"], 5)
        self.assertIn("result = base / divisor", report["source_context"]["code_snippet"])


if __name__ == "__main__":
    unittest.main()
