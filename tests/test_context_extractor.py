"""TraceLens AI - Unit Tests for Context Extractor.

Tests the secure extraction of source code context surrounding specific lines,
including path resolution, path traversal prevention, sensitive file blocking,
and graceful handling of boundary conditions and invalid inputs.
"""

import os
from pathlib import Path
import tempfile
import unittest

from backend.context_extractor import extract_context, is_sensitive_file


class TestContextExtractor(unittest.TestCase):
    """Test suite for backend.context_extractor."""

    def setUp(self):
        """Create a temporary project root directory and test fixtures."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root_path = Path(self.temp_dir.name).resolve()

        # Create a sample Python source file with 10 lines
        self.sample_code = "\n".join(f"def line_{i}(): pass" for i in range(1, 11))
        self.sample_file = self.root_path / "sample.py"
        self.sample_file.write_text(self.sample_code, encoding="utf-8")

        # Create a nested directory with another file
        self.sub_dir = self.root_path / "subpkg"
        self.sub_dir.mkdir()
        self.sub_file = self.sub_dir / "module.py"
        self.sub_file.write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")

        # Create an empty file
        self.empty_file = self.root_path / "empty.py"
        self.empty_file.write_text("", encoding="utf-8")

    def tearDown(self):
        """Clean up the temporary directory."""
        self.temp_dir.cleanup()

    # 1. Successful extraction
    def test_successful_extraction_relative_path(self):
        result = extract_context("sample.py", 5, project_root=self.root_path, window_size=2)
        self.assertTrue(result["success"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["target_line"], 5)
        self.assertEqual(result["start_line"], 3)
        self.assertEqual(result["end_line"], 7)
        self.assertEqual(result["total_lines"], 10)
        self.assertEqual(len(result["lines"]), 5)

        # Check target line marker
        target_entry = [entry for entry in result["lines"] if entry["is_target"]]
        self.assertEqual(len(target_entry), 1)
        self.assertEqual(target_entry[0]["line_number"], 5)
        self.assertEqual(target_entry[0]["content"], "def line_5(): pass")
        self.assertIn("def line_5(): pass", result["code_snippet"])
        self.assertIn(">    5 | def line_5(): pass", result["formatted_snippet"])

    def test_successful_extraction_absolute_path(self):
        result = extract_context(self.sample_file, 4, project_root=self.root_path, window_size=1)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 3)
        self.assertEqual(result["end_line"], 5)
        self.assertEqual(len(result["lines"]), 3)

    def test_successful_extraction_nested_file(self):
        result = extract_context("subpkg/module.py", 2, project_root=self.root_path, window_size=1)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 1)
        self.assertEqual(result["end_line"], 3)
        self.assertEqual(result["lines"][1]["content"], "y = 2")
        self.assertTrue(result["lines"][1]["is_target"])

    # 2. Boundary lines
    def test_boundary_line_first_line(self):
        result = extract_context("sample.py", 1, project_root=self.root_path, window_size=3)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 1)
        self.assertEqual(result["end_line"], 4)
        self.assertEqual(result["lines"][0]["line_number"], 1)
        self.assertTrue(result["lines"][0]["is_target"])

    def test_boundary_line_last_line(self):
        result = extract_context("sample.py", 10, project_root=self.root_path, window_size=3)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 7)
        self.assertEqual(result["end_line"], 10)
        self.assertEqual(result["lines"][-1]["line_number"], 10)
        self.assertTrue(result["lines"][-1]["is_target"])

    def test_boundary_window_size_zero(self):
        result = extract_context("sample.py", 5, project_root=self.root_path, window_size=0)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 5)
        self.assertEqual(result["end_line"], 5)
        self.assertEqual(len(result["lines"]), 1)
        self.assertTrue(result["lines"][0]["is_target"])

    def test_single_line_file(self):
        single_file = self.root_path / "single.py"
        single_file.write_text("print('hello')", encoding="utf-8")
        result = extract_context("single.py", 1, project_root=self.root_path, window_size=5)
        self.assertTrue(result["success"])
        self.assertEqual(result["start_line"], 1)
        self.assertEqual(result["end_line"], 1)
        self.assertEqual(len(result["lines"]), 1)

    # 3. Missing files
    def test_missing_file(self):
        result = extract_context("nonexistent.py", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("File not found", result["error"])

    def test_missing_file_in_existing_subdir(self):
        result = extract_context("subpkg/missing.py", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("File not found", result["error"])

    # 4. Invalid line numbers
    def test_invalid_line_number_zero(self):
        result = extract_context("sample.py", 0, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("Invalid line number", result["error"])

    def test_invalid_line_number_negative(self):
        result = extract_context("sample.py", -5, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("Invalid line number", result["error"])

    def test_invalid_line_number_exceeds_total(self):
        result = extract_context("sample.py", 999, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("exceeds total file lines", result["error"])

    def test_invalid_line_number_types(self):
        for invalid_line in ["5", None, 3.14, True, [1]]:
            with self.subTest(line=invalid_line):
                result = extract_context("sample.py", invalid_line, project_root=self.root_path)
                self.assertFalse(result["success"])
                self.assertIn("Invalid line number", result["error"])

    # 5. Excluded sensitive files
    def test_excluded_dotenv_files(self):
        for env_name in [".env", ".env.local", ".env.production", ".ENV"]:
            env_file = self.root_path / env_name
            env_file.write_text("SECRET_KEY=12345\n", encoding="utf-8")
            result = extract_context(env_name, 1, project_root=self.root_path)
            self.assertFalse(result["success"])
            self.assertIn("sensitive or excluded", result["error"])

    def test_excluded_credential_and_key_files(self):
        sensitive_names = [
            "credentials.json",
            "service_account.json",
            "private.key",
            "certificate.pem",
            "id_rsa",
            "id_ed25519",
        ]
        for name in sensitive_names:
            file_path = self.root_path / name
            file_path.write_text("super_secret_content\n", encoding="utf-8")
            result = extract_context(name, 1, project_root=self.root_path)
            self.assertFalse(result["success"])
            self.assertIn("sensitive or excluded", result["error"])

    def test_excluded_sensitive_directory(self):
        git_dir = self.root_path / ".git"
        git_dir.mkdir()
        git_config = git_dir / "config"
        git_config.write_text("[core]\nrepositoryformatversion = 0\n", encoding="utf-8")
        result = extract_context(".git/config", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("sensitive or excluded", result["error"])

    def test_custom_excluded_patterns(self):
        custom_file = self.root_path / "internal_report.txt"
        custom_file.write_text("Confidential details\n", encoding="utf-8")
        result = extract_context(
            "internal_report.txt",
            1,
            project_root=self.root_path,
            custom_excluded_patterns=["internal_report"],
        )
        self.assertFalse(result["success"])
        self.assertIn("sensitive or excluded", result["error"])

    # 6. Path traversal and escapes
    def test_path_traversal_relative_parent(self):
        result = extract_context("../outside.py", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("Path traversal forbidden", result["error"])

    def test_path_traversal_deep_escape(self):
        result = extract_context(
            "subpkg/../../../../../../windows/win.ini", 1, project_root=self.root_path
        )
        self.assertFalse(result["success"])
        self.assertIn("Path traversal forbidden", result["error"])

    def test_absolute_path_outside_root(self):
        # Create a separate temp directory outside project root
        with tempfile.TemporaryDirectory() as outside_dir:
            outside_file = Path(outside_dir) / "secret.py"
            outside_file.write_text("x = 42\n", encoding="utf-8")
            result = extract_context(outside_file, 1, project_root=self.root_path)
            self.assertFalse(result["success"])
            self.assertIn("Path traversal forbidden", result["error"])

    def test_symlink_escape_outside_root(self):
        # Create an outside file and try symlinking into the root
        with tempfile.TemporaryDirectory() as outside_dir:
            outside_file = Path(outside_dir) / "outside_target.py"
            outside_file.write_text("val = 99\n", encoding="utf-8")
            link_path = self.root_path / "symlink_escape.py"

            try:
                os.symlink(outside_file, link_path)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported or permitted in this environment")

            result = extract_context("symlink_escape.py", 1, project_root=self.root_path)
            self.assertFalse(result["success"])
            self.assertIn("Path traversal forbidden", result["error"])

    # 7. Additional error and edge cases
    def test_empty_file_handling(self):
        result = extract_context("empty.py", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("File is empty", result["error"])

    def test_path_is_directory(self):
        result = extract_context("subpkg", 1, project_root=self.root_path)
        self.assertFalse(result["success"])
        self.assertIn("not a regular file", result["error"])

    def test_empty_or_none_path(self):
        for empty_val in ["", "   ", None]:
            with self.subTest(val=empty_val):
                result = extract_context(empty_val, 1, project_root=self.root_path)
                self.assertFalse(result["success"])
                self.assertIn("File path must not be empty or None", result["error"])

    def test_invalid_project_root(self):
        nonexistent_root = self.root_path / "nonexistent_dir"
        result = extract_context("sample.py", 1, project_root=nonexistent_root)
        self.assertFalse(result["success"])
        self.assertIn("Project root does not exist", result["error"])


if __name__ == "__main__":
    unittest.main()
