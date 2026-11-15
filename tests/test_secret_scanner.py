"""TraceLens AI - Unit and Security Tests for Secret Scanner.

Verifies:
- Detection of Google / Gemini API keys, OpenAI keys, GitHub tokens, AWS keys, Slack tokens, private keys, and passwords.
- Secret masking: guarantees raw secret values are never exposed in reports or logs.
- Redaction: replaces sensitive tokens with structured redaction tags.
- False positive resistance: excludes common student placeholders, dummy values, and test strings.
- Project-wide directory scanning and integration with sensitive file detection.
- Redaction inside the AI analyzer prompt builder.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
import unittest

from backend.ai_analyzer import _build_prompt, analyze_root_cause
from backend.secret_scanner import (
    is_placeholder,
    mask_secret,
    redact_secrets,
    scan_project_secrets,
    scan_text_for_secrets,
)


class TestSecretScannerDetection(unittest.TestCase):
    """Test detection across diverse secret categories."""

    def test_detect_google_api_key(self):
        """Verify detection of Google / Gemini API keys."""
        # 39 chars total: 'AIza' + 35 chars
        raw_key = "AIzaSyD1234567890123456789012345678901"
        code = f'gemini_key = "{raw_key}"\nprint("Connecting...")\n'

        findings = scan_text_for_secrets(code, file_name="app.py")

        self.assertGreaterEqual(len(findings), 1)
        google_finding = next((f for f in findings if f.category == "Google API Key"), None)
        self.assertIsNotNone(google_finding)
        self.assertEqual(google_finding.line_number, 1)
        self.assertEqual(google_finding.file_name, "app.py")
        # Ensure raw secret is never present in masked_value
        self.assertNotIn(raw_key, google_finding.masked_value)
        self.assertTrue(google_finding.masked_value.startswith("AIza..."))

    def test_detect_openai_api_keys(self):
        """Verify detection of OpenAI legacy and project-scoped API keys."""
        legacy_key = "sk-1234567890abcdef1234567890abcdef"
        project_key = "sk-proj-abcdef1234567890abcdef1234567890abcdef123456"
        code = f'k1 = "{legacy_key}"\nk2 = "{project_key}"\n'

        findings = scan_text_for_secrets(code)
        openai_findings = [f for f in findings if f.category == "OpenAI API Key"]
        self.assertEqual(len(openai_findings), 2)
        for f in openai_findings:
            self.assertNotIn(legacy_key, f.masked_value)
            self.assertNotIn(project_key, f.masked_value)

    def test_detect_github_tokens(self):
        """Verify detection of classic and fine-grained GitHub personal access tokens."""
        classic_pat = "ghp_" + "123456789012345678901234567890123456"
        fine_grained = "github_pat_" + "A" * 82
        code = f'token1 = "{classic_pat}"\ntoken2 = "{fine_grained}"\n'

        findings = scan_text_for_secrets(code)
        gh_findings = [f for f in findings if f.category == "GitHub Token"]
        self.assertEqual(len(gh_findings), 2)

    def test_detect_aws_access_key(self):
        """Verify detection of AWS Access Key IDs."""
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        code = f'aws_access_key_id = "{aws_key}"\n'

        findings = scan_text_for_secrets(code)
        aws_findings = [f for f in findings if f.category == "AWS Access Key"]
        self.assertEqual(len(aws_findings), 1)
        self.assertNotIn(aws_key, aws_findings[0].masked_value)

    def test_detect_slack_token(self):
        """Verify detection of Slack bot and user tokens."""
        slack_token = "xox" + "b-123456789012-1234567890123-abcdef1234567890abcdef"
        code = f'slack_client = SlackClient("{slack_token}")\n'

        findings = scan_text_for_secrets(code)
        slack_findings = [f for f in findings if f.category == "Slack Token"]
        self.assertEqual(len(slack_findings), 1)

    def test_detect_private_keys(self):
        """Verify detection of PEM private key headers."""
        pem_key = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA0Y1+W...\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        findings = scan_text_for_secrets(pem_key)
        pk_findings = [f for f in findings if f.category == "Private Key"]
        self.assertEqual(len(pk_findings), 1)
        self.assertEqual(pk_findings[0].masked_value, "-----BEGIN [REDACTED PRIVATE KEY]-----")

    def test_detect_hardcoded_passwords_and_generic_keys(self):
        """Verify detection of generic password and API key variable assignments."""
        code = (
            'db_password = "SuperSecretPassword123!"\n'
            'custom_api_key = "a1b2c3d4e5f6g7h8i9j0k1l2"\n'
        )
        findings = scan_text_for_secrets(code)
        categories = {f.category for f in findings}
        self.assertIn("Hardcoded Password", categories)
        self.assertIn("Hardcoded API Key", categories)

    def test_password_masking_complete_privacy(self):
        """Verify password masking never reveals partial characters of the password."""
        masked = mask_secret("SuperSecretPassword123!", "Hardcoded Password")
        self.assertEqual(masked, "***REDACTED***")
        self.assertNotIn("Super", masked)
        self.assertNotIn("123", masked)


class TestSecretScannerFalsePositives(unittest.TestCase):
    """Test that common student placeholders, dummy values, and test strings are not flagged."""

    def test_common_student_placeholders(self):
        """Verify that typical student template placeholders are ignored."""
        clean_code = """
# Student Assignment Template
api_key = "your_api_key_here"
gemini_key = "your-api-key"
token = "insert_token_here"
password = "my_password"
dummy = "dummy_password"
test_key = "test_key"
placeholder = "changeme"
sample = "example_key"
empty = ""
short = "123"
repeating = "xxxxxxxxxxxxxxxxxx"
"""
        findings = scan_text_for_secrets(clean_code)
        self.assertEqual(findings, [])

    def test_is_placeholder_utility(self):
        """Unit test for is_placeholder helper function."""
        self.assertTrue(is_placeholder("your_api_key_here"))
        self.assertTrue(is_placeholder("YOUR_API_KEY"))
        self.assertTrue(is_placeholder("INSERT_TOKEN_HERE"))
        self.assertTrue(is_placeholder("test_password"))
        self.assertTrue(is_placeholder("example_secret"))
        self.assertTrue(is_placeholder("xxxxxxxxxxxxxxxx"))
        self.assertFalse(is_placeholder("AIzaSyD1234567890123456789012345678901"))


class TestSecretScannerRedaction(unittest.TestCase):
    """Test text redaction and AI prompt sanitization."""

    def test_redact_secrets_in_source_text(self):
        """Verify redact_secrets substitutes raw secrets with tags."""
        raw_key = "AIzaSyD1234567890123456789012345678901"
        raw_pass = "ProductionPassword2026!#"
        source = (
            f'# Config\n'
            f'api_key = "{raw_key}"\n'
            f'password = "{raw_pass}"\n'
            f'print("Active")\n'
        )

        sanitized, findings = redact_secrets(source, file_name="config.py")

        # Confirm raw secrets are completely scrubbed from sanitized text
        self.assertNotIn(raw_key, sanitized)
        self.assertNotIn(raw_pass, sanitized)
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", sanitized)
        self.assertIn("[REDACTED_PASSWORD]", sanitized)
        self.assertIn('print("Active")', sanitized)
        self.assertEqual(len(findings), 2)

    def test_ai_analyzer_prompt_scrubs_secrets(self):
        """Verify _build_prompt in ai_analyzer automatically scrubs secrets before Gemini."""
        secret_key = "AIzaSyD9876543210987654321098765432109"
        report = {
            "status": "success",
            "exception_type": "ValueError",
            "exception_message": f"Authentication failed with key: {secret_key}",
            "file_name": "auth.py",
            "line_number": 12,
            "function_name": "login",
            "source_context": {
                "success": True,
                "formatted_snippet": f'>   12 |   token = "{secret_key}"',
            },
            "frames": [{"file_name": "auth.py", "line_number": 12, "function_name": "login"}],
            "limitations": [],
        }

        prompt = _build_prompt(report)

        # Confirm the raw secret was purged from both message and source block
        self.assertNotIn(secret_key, prompt)
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", prompt)

    def test_ai_analyzer_demo_mode_scrubs_secrets(self):
        """Verify demo mode AI outputs sanitize secrets in messages and snippets."""
        secret_key = "AIzaSyD9876543210987654321098765432109"
        report = {
            "status": "success",
            "exception_type": "RuntimeError",
            "exception_message": f"Connection key {secret_key} failed",
            "file_name": "app.py",
            "line_number": 5,
            "function_name": "init",
            "source_context": {
                "success": True,
                "code_snippet": f'token = "{secret_key}"',
            },
            "frames": [{"file_name": "app.py", "line_number": 5, "function_name": "init"}],
            "limitations": [],
        }

        result = analyze_root_cause(report, demo=True)

        self.assertTrue(result["success"])
        self.assertNotIn(secret_key, result["root_cause"])
        self.assertNotIn(secret_key, result["explanation"])
        for ev in result["evidence"]:
            self.assertNotIn(secret_key, ev)
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", result["root_cause"])


class TestSecretScannerProjectScan(unittest.TestCase):
    """Test project-wide directory scanning."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_proj_secrets_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_scan_project_secrets(self):
        """Verify recursive project scanning finds secrets while respecting ignore lists."""
        # 1. Create clean file
        (self.temp_dir / "clean.py").write_text("x = 10\ny = 20\n", encoding="utf-8")

        # 2. Create file with real secret
        secret_key = "AIzaSyD9999999999999999999999999999999"
        (self.temp_dir / "service.py").write_text(f'api_key = "{secret_key}"\n', encoding="utf-8")

        # 3. Create file with placeholder (should not flag)
        (self.temp_dir / "template.py").write_text('key = "your_api_key_here"\n', encoding="utf-8")

        # 4. Create .env file (should flag as sensitive file)
        (self.temp_dir / ".env").write_text("DATABASE_URL=postgres://...\n", encoding="utf-8")

        # 5. Create .git/config with mock secret (should be skipped entirely)
        git_dir = self.temp_dir / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text('secret = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

        report = scan_project_secrets(self.temp_dir)

        self.assertTrue(report["has_secrets"])
        self.assertGreaterEqual(report["total_findings"], 2)
        # Verify .env was caught as a sensitive file
        self.assertIn(".env", report["sensitive_files_detected"])
        # Verify .git was skipped
        self.assertFalse(any(".git" in f.get("file_name", "") for f in report["findings"]))
        # Verify clean.py and template.py did not produce false positives
        self.assertFalse(any(f.get("file_name") == "template.py" for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
