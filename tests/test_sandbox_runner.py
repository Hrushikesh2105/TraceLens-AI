"""Tests for Stage 5: Fix Verification Engine (backend/sandbox_runner.py)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from backend.fix_preview import (
    FixProposal,
    _hash_content,
    generate_unified_diff,
)
from backend.sandbox_runner import (
    MAX_OUTPUT_BYTES,
    IsolatedContainerBackend,
    MockSandboxBackend,
    RestrictedSubprocessBackend,
    TestCaseResult,
    TestExecutionResult,
    VerificationReport,
    _cap_output,
    _communicate_with_limit,
    _compare_test_results,
    _parse_unittest_output,
    _sanitize_environment,
    _terminate_process_tree,
    verify_fix,
)


class TestEnvironmentSanitization(unittest.TestCase):
    """Test environment sanitization and API key/credential stripping."""

    def test_strips_api_keys_and_secrets(self) -> None:
        dirty_env = {
            "PATH": "/usr/bin;C:\\Windows",
            "SYSTEMROOT": "C:\\Windows",
            "GEMINI_API_KEY": "AIzaSySecretKey123",
            "OPENAI_API_KEY": "sk-secret987",
            "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "GITHUB_TOKEN": "ghp_" + "randomtoken123456",
            "DB_PASSWORD": "supersecretpassword",
            "AUTH_SECRET": "jwt-token-key",
            "PRIVATE_KEY": "-----BEGIN RSA PRIVATE KEY-----",
            "TEMP": "C:\\Temp",
        }
        clean = _sanitize_environment(base_env=dirty_env)

        # Confirm safe OS vars are preserved
        self.assertIn("PATH", clean)
        self.assertEqual(clean["PATH"], "/usr/bin;C:\\Windows")
        self.assertIn("SYSTEMROOT", clean)
        self.assertIn("TEMP", clean)

        # Confirm safety flags added
        self.assertEqual(clean["PYTHONUNBUFFERED"], "1")
        self.assertEqual(clean["PYTHONDONTWRITEBYTECODE"], "1")

        # Confirm every secret is stripped
        self.assertNotIn("GEMINI_API_KEY", clean)
        self.assertNotIn("OPENAI_API_KEY", clean)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
        self.assertNotIn("GITHUB_TOKEN", clean)
        self.assertNotIn("DB_PASSWORD", clean)
        self.assertNotIn("AUTH_SECRET", clean)
        self.assertNotIn("PRIVATE_KEY", clean)

    def test_strips_secrets_from_extra_env(self) -> None:
        base = {"PATH": "C:\\bin"}
        extra = {
            "CUSTOM_SAFE_VAR": "hello",
            "LEAKY_API_SECRET": "do-not-leak",
            "MY_TOKEN_VAR": "bad-token",
        }
        clean = _sanitize_environment(base_env=base, extra_env=extra)
        self.assertEqual(clean.get("CUSTOM_SAFE_VAR"), "hello")
        self.assertNotIn("LEAKY_API_SECRET", clean)
        self.assertNotIn("MY_TOKEN_VAR", clean)


class TestUnittestOutputParsing(unittest.TestCase):
    """Test parsing verbose unittest output into structured TestExecutionResult."""

    def test_parse_standard_verbose_output(self) -> None:
        raw = (
            "test_add (test_calc.TestCalc) ... ok\n"
            "test_sub (test_calc.TestCalc) ... ok\n"
            "test_fail (test_calc.TestCalc) ... FAIL\n"
            "test_err (test_calc.TestCalc) ... ERROR\n"
            "test_skip (test_calc.TestCalc) ... skipped 'not on windows'\n"
            "\n"
            "======================================================================\n"
            "FAIL: test_fail (test_calc.TestCalc)\n"
            "----------------------------------------------------------------------\n"
            "Traceback (most recent call last):\n"
            "  File \"test_calc.py\", line 15, in test_fail\n"
            "AssertionError: 1 != 2\n"
            "\n"
            "======================================================================\n"
            "ERROR: test_err (test_calc.TestCalc)\n"
            "----------------------------------------------------------------------\n"
            "Traceback (most recent call last):\n"
            "  File \"test_calc.py\", line 20, in test_err\n"
            "ZeroDivisionError: division by zero\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 5 tests in 0.042s\n"
            "\n"
            "FAILED (failures=1, errors=1, skipped=1)\n"
        )
        res = _parse_unittest_output(raw, returncode=1, duration=0.042)
        self.assertFalse(res.success)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.total_tests, 5)
        self.assertEqual(res.passed_count, 2)
        self.assertEqual(res.failed_count, 1)
        self.assertEqual(res.error_count, 1)
        self.assertEqual(res.skipped_count, 1)

        fail_case = next(tc for tc in res.test_cases if tc.name == "test_fail")
        self.assertEqual(fail_case.status, "failed")
        self.assertIn("AssertionError: 1 != 2", str(fail_case.message))

        err_case = next(tc for tc in res.test_cases if tc.name == "test_err")
        self.assertEqual(err_case.status, "error")
        self.assertIn("ZeroDivisionError: division by zero", str(err_case.message))

        skip_case = next(tc for tc in res.test_cases if tc.name == "test_skip")
        self.assertEqual(skip_case.status, "skipped")
        self.assertEqual(skip_case.message, "not on windows")

    def test_parse_verbose_with_docstrings(self) -> None:
        raw = (
            "test_one (pkg.TestModule.test_one)\n"
            "Method docstring here. ... ok\n"
            "test_two (pkg.TestModule.test_two)\n"
            "Another docstring. ... FAIL\n"
            "\n"
            "======================================================================\n"
            "FAIL: test_two (pkg.TestModule.test_two)\n"
            "----------------------------------------------------------------------\n"
            "Traceback (most recent call last):\n"
            "AssertionError: failed\n"
        )
        res = _parse_unittest_output(raw, returncode=1, duration=0.015)
        self.assertEqual(res.total_tests, 2)
        self.assertEqual(res.passed_count, 1)
        self.assertEqual(res.failed_count, 1)

    def test_parse_fallback_when_non_verbose(self) -> None:
        raw = "Ran 3 tests in 0.010s\n\nOK\n"
        res = _parse_unittest_output(raw, returncode=0, duration=0.010)
        self.assertTrue(res.success)
        self.assertEqual(res.total_tests, 3)
        self.assertEqual(res.passed_count, 3)

    def test_parse_expected_failure_and_unexpected_success(self) -> None:
        raw = (
            "test_xfail (test_mod.TestMod) ... expected failure\n"
            "test_xpass (test_mod.TestMod) ... unexpected success\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 2 tests in 0.010s\n"
            "\n"
            "FAILED (unexpected successes=1)\n"
        )
        res = _parse_unittest_output(raw, returncode=1, duration=0.010)
        self.assertEqual(res.total_tests, 2)
        xfail = next(tc for tc in res.test_cases if tc.name == "test_xfail")
        self.assertEqual(xfail.status, "expected_failure")
        xpass = next(tc for tc in res.test_cases if tc.name == "test_xpass")
        self.assertEqual(xpass.status, "unexpected_success")



class TestDifferentialComparison(unittest.TestCase):
    """Test before-and-after differential outcome categorization."""

    def test_fully_resolved(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_a (TestA)", "test_a", "TestA", "passed"),
                TestCaseResult("test_b (TestA)", "test_b", "TestA", "failed"),
            ],
        )
        postfix = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=2,
            passed_count=2,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_a (TestA)", "test_a", "TestA", "passed"),
                TestCaseResult("test_b (TestA)", "test_b", "TestA", "passed"),
            ],
        )
        fixed, persistent, regressions, skipped, res_stat = _compare_test_results(baseline, postfix)
        self.assertEqual(fixed, ["test_b (TestA)"])
        self.assertEqual(persistent, [])
        self.assertEqual(regressions, [])
        self.assertEqual(res_stat, "fully_resolved")

    def test_partially_resolved(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=3,
            passed_count=1,
            failed_count=2,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_a (TestA)", "test_a", "TestA", "passed"),
                TestCaseResult("test_b (TestA)", "test_b", "TestA", "failed"),
                TestCaseResult("test_c (TestA)", "test_c", "TestA", "failed"),
            ],
        )
        postfix = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=3,
            passed_count=2,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_a (TestA)", "test_a", "TestA", "passed"),
                TestCaseResult("test_b (TestA)", "test_b", "TestA", "passed"),
                TestCaseResult("test_c (TestA)", "test_c", "TestA", "failed"),
            ],
        )
        fixed, persistent, regressions, skipped, res_stat = _compare_test_results(baseline, postfix)
        self.assertEqual(fixed, ["test_b (TestA)"])
        self.assertEqual(persistent, ["test_c (TestA)"])
        self.assertEqual(regressions, [])
        self.assertEqual(res_stat, "partially_resolved")

    def test_regression_detected(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_pass (TestA)", "test_pass", "TestA", "passed"),
                TestCaseResult("test_fail (TestA)", "test_fail", "TestA", "failed"),
            ],
        )
        postfix = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            test_cases=[
                TestCaseResult("test_pass (TestA)", "test_pass", "TestA", "failed"),  # regression!
                TestCaseResult("test_fail (TestA)", "test_fail", "TestA", "passed"),
            ],
        )
        fixed, persistent, regressions, skipped, res_stat = _compare_test_results(baseline, postfix)
        self.assertEqual(fixed, ["test_fail (TestA)"])
        self.assertEqual(persistent, [])
        self.assertEqual(regressions, ["test_pass (TestA)"])
        self.assertEqual(res_stat, "regression_detected")


class TestVerificationEngineSecurityAndPolicies(unittest.TestCase):
    """Test safety constraints, authorization checks, and execution isolation policies."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_test_verify_")
        self.project_path = Path(self.temp_dir)
        self.target_file = self.project_path / "app.py"
        self.original_code = "def append_item(x, items=[]):\n    items.append(x)\n    return items\n"
        self.target_file.write_text(self.original_code, encoding="utf-8")
        self.orig_hash = _hash_content(self.original_code)

        fixed_code = "def append_item(x, items=None):\n    if items is None:\n        items = []\n    items.append(x)\n    return items\n"
        diff = generate_unified_diff(self.original_code, fixed_code, "app.py")

        self.proposal = FixProposal(
            file_path="app.py",
            line_number=1,
            rule_id="mutable-default",
            original_code="def append_item(x, items=[]):",
            suggested_code="def append_item(x, items=None):\n    if items is None:\n        items = []",
            reason="Avoid shared mutable default argument.",
            risks="Low risk.",
            diff=diff,
            can_auto_fix=True,
            manual_review_note=None,
            original_hash=self.orig_hash,
            is_valid_syntax=True,
            suggested_full_code=fixed_code,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_refuses_execution_without_user_approval(self) -> None:
        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=False,
        )
        self.assertEqual(report.status, "approval_required")
        self.assertFalse(report.user_approved)
        self.assertEqual(report.isolation_type, "none")
        self.assertIn("approval", report.summary.lower())

    def test_refuses_unisolated_host_execution_by_default_if_container_missing(self) -> None:
        # IsolatedContainerBackend will report unavailable if docker/podman is absent
        container_backend = IsolatedContainerBackend(runtime_bin="/non/existent/runtime")
        self.assertFalse(container_backend.is_available())

        # If user approved, but container is missing and allow_unisolated_host_execution=False:
        # Must refuse execution!
        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            allow_unisolated_host_execution=False,
            # We simulate container missing by running default resolution without container
        )
        # Note: on machines without docker in PATH, default is refused_insecure_environment
        # If docker is installed, it uses isolated_container.
        if not shutil.which("docker") and not shutil.which("podman"):
            self.assertEqual(report.status, "refused_insecure_environment")
            self.assertIn("refused", report.summary.lower())

    def test_mock_backend_verification_success(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_append (TestApp)", "test_append", "TestApp", "failed")],
        )
        postfix = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=1,
            passed_count=1,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_append (TestApp)", "test_append", "TestApp", "passed")],
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
            revert_after_verification=True,
        )

        self.assertEqual(report.status, "verified")
        self.assertEqual(report.resolution_status, "fully_resolved")
        self.assertEqual(report.fixed_tests, ["test_append (TestApp)"])
        self.assertEqual(report.persistent_failures, [])
        self.assertEqual(report.new_failures, [])
        self.assertTrue(report.rolled_back)
        self.assertEqual(self.target_file.read_text(encoding="utf-8"), self.original_code)

    def test_automatic_rollback_on_regression(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[
                TestCaseResult("test_1 (TestApp)", "test_1", "TestApp", "passed"),
                TestCaseResult("test_2 (TestApp)", "test_2", "TestApp", "failed"),
            ],
        )
        # Postfix fixes test_2 but breaks test_1
        postfix = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[
                TestCaseResult("test_1 (TestApp)", "test_1", "TestApp", "failed"),
                TestCaseResult("test_2 (TestApp)", "test_2", "TestApp", "passed"),
            ],
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
            auto_rollback_on_regression=True,
        )

        self.assertEqual(report.status, "regression_detected")
        self.assertEqual(report.resolution_status, "regression_detected")
        self.assertEqual(report.new_failures, ["test_1 (TestApp)"])
        self.assertTrue(report.rolled_back)
        self.assertIn("Automatically rolled back", str(report.rollback_message))
        # Ensure file content was rolled back to pristine original
        self.assertEqual(self.target_file.read_text(encoding="utf-8"), self.original_code)

    def test_stale_proposal_rejected(self) -> None:
        # Mutate target file so hash mismatches
        self.target_file.write_text("# mutated external edit\n" + self.original_code, encoding="utf-8")

        mock_backend = MockSandboxBackend()
        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )
        self.assertEqual(report.status, "stale_proposal")
        self.assertIn("stale", report.summary.lower())

    def test_report_json_serializability(self) -> None:
        baseline = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=1,
            passed_count=1,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_ok (Test)", "test_ok", "Test", "passed")],
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=baseline)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )
        d = report.to_dict()
        self.assertIsInstance(d, dict)
        json_str = report.to_json()
        parsed = json.loads(json_str)
        self.assertEqual(parsed["proposal_id"], report.proposal_id)
        self.assertEqual(parsed["status"], report.status)

    def test_unresolved_failure_reported(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_f (Test)", "test_f", "Test", "failed")],
        )
        # Postfix still fails
        postfix = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_f (Test)", "test_f", "Test", "failed")],
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )
        self.assertEqual(report.status, "unresolved")
        self.assertEqual(report.resolution_status, "unresolved")
        self.assertEqual(report.persistent_failures, ["test_f (Test)"])
        self.assertEqual(report.fixed_tests, [])

    def test_inconclusive_when_no_tests_changed(self) -> None:
        baseline = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=1,
            passed_count=1,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_p (Test)", "test_p", "Test", "passed")],
        )
        postfix = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=1,
            passed_count=1,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_p (Test)", "test_p", "Test", "passed")],
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )
        self.assertEqual(report.status, "inconclusive")
        self.assertEqual(report.resolution_status, "unchanged")

    def test_container_backend_missing_runtime_returns_error(self) -> None:
        backend = IsolatedContainerBackend(runtime_bin="/non/existent/bin")
        res = backend.run_tests(self.project_path)
        self.assertFalse(res.success)
        self.assertIn("not available", str(res.error_message))

    def test_container_backend_refuses_root_directory_and_docker_socket(self) -> None:
        # Create an available backend with dummy path
        backend = IsolatedContainerBackend()
        # Even if runtime were available, mounting root dir is strictly refused
        root_dir = Path("C:\\").resolve() if os.name == "nt" else Path("/").resolve()
        res_root = backend.run_tests(root_dir)
        self.assertFalse(res_root.success)
        self.assertIn("system root directory", str(res_root.error_message).lower())

        # Socket path is strictly refused
        socket_dir = self.project_path / "docker.sock"
        res_sock = backend.run_tests(socket_dir)
        self.assertFalse(res_sock.success)
        self.assertIn("container socket", str(res_sock.error_message).lower())

    def test_rollback_on_postfix_timeout(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_app (TestApp)", "test_app", "TestApp", "failed")],
        )
        postfix_timeout = TestExecutionResult(
            success=False,
            returncode=-1,
            total_tests=0,
            passed_count=0,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=10.0,
            timed_out=True,
            raw_output="",
            error_message="Test execution timed out after 10.0s.",
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix_timeout)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )

        self.assertEqual(report.status, "execution_failed")
        self.assertTrue(report.rolled_back)
        self.assertIn("timeout", str(report.rollback_message).lower())
        # Ensure file content was rolled back to pristine original
        self.assertEqual(self.target_file.read_text(encoding="utf-8"), self.original_code)

    def test_rollback_on_postfix_execution_failure(self) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.01,
            test_cases=[TestCaseResult("test_app (TestApp)", "test_app", "TestApp", "failed")],
        )
        postfix_crash = TestExecutionResult(
            success=False,
            returncode=2,
            total_tests=0,
            passed_count=0,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.02,
            timed_out=False,
            raw_output="SyntaxError: invalid syntax",
            error_message="Command failed with exit code 2.",
        )
        mock_backend = MockSandboxBackend(baseline_result=baseline, postfix_result=postfix_crash)

        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            backend=mock_backend,
        )

        self.assertEqual(report.status, "execution_failed")
        self.assertTrue(report.rolled_back)
        self.assertIn("failure", str(report.rollback_message).lower())
        self.assertEqual(self.target_file.read_text(encoding="utf-8"), self.original_code)

    def test_output_capping_limit(self) -> None:
        large_chunk = "A" * (MAX_OUTPUT_BYTES + 1024)
        capped = _cap_output(large_chunk)
        self.assertIn("Output truncated: exceeded", capped)
        self.assertLessEqual(len(capped), MAX_OUTPUT_BYTES + 200)

    def test_environment_sanitizer_home_and_userprofile_isolation(self) -> None:
        dirty_env = {
            "PATH": "/usr/bin;C:\\Windows",
            "USERPROFILE": "C:\\Users\\sensitive_host_user",
            "HOME": "/home/sensitive_host_user",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "DOCKER_HOST": "tcp://localhost:2375",
            "GCP_CREDENTIALS": "cert",
        }
        clean = _sanitize_environment(base_env=dirty_env, project_root=self.project_path)
        self.assertEqual(clean["USERPROFILE"], str(self.project_path.resolve()))
        self.assertEqual(clean["HOME"], str(self.project_path.resolve()))
        self.assertEqual(clean["PYTHONPATH"], str(self.project_path.resolve()))
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
        self.assertNotIn("DOCKER_HOST", clean)
        self.assertNotIn("GCP_CREDENTIALS", clean)

    def test_approval_required_even_if_unisolated_host_execution_flagged(self) -> None:
        # If user_approved is False, setting allow_unisolated_host_execution=True must NOT bypass approval
        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=False,
            allow_unisolated_host_execution=True,
        )
        self.assertEqual(report.status, "approval_required")
        self.assertFalse(report.user_approved)

    def test_process_tree_termination(self) -> None:
        import subprocess
        import sys
        import time

        code = (
            "import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "time.sleep(60)\n"
        )
        parent = subprocess.Popen([sys.executable, "-c", code])
        time.sleep(0.5)
        _terminate_process_tree(parent)
        # Verify parent terminates
        try:
            parent.wait(timeout=3.0)
        except Exception:
            parent.kill()
        self.assertIsNotNone(parent.poll())

    def test_streaming_limit_discards_excess_without_memory_exhaustion(self) -> None:
        import subprocess
        import sys

        # Code produces 256 KB of text
        code = "import sys; sys.stdout.write('A' * (256 * 1024)); sys.stdout.flush()"
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        limit = 16 * 1024  # 16 KB
        out, err, timed_out, truncated = _communicate_with_limit(proc, timeout=5.0, max_bytes=limit)
        self.assertEqual(len(out), limit)
        self.assertTrue(truncated)
        self.assertFalse(timed_out)

    def test_subprocess_temporary_workspace_allows_tempfile_creation(self) -> None:
        # Write test that uses tempfile to ensure separate safe temporary workspace works
        temp_test_dir = self.project_path / "tests"
        temp_test_dir.mkdir(parents=True, exist_ok=True)
        t_file = temp_test_dir / "test_temp_usage.py"
        t_file.write_text(
            "import unittest\n"
            "import tempfile\n"
            "class TestTemp(unittest.TestCase):\n"
            "    def test_temp_write(self):\n"
            "        with tempfile.NamedTemporaryFile(mode='w+', delete=True) as f:\n"
            "            f.write('safe temporary data')\n"
            "            f.seek(0)\n"
            "            self.assertEqual(f.read(), 'safe temporary data')\n",
            encoding="utf-8",
        )
        backend = RestrictedSubprocessBackend()
        result = backend.run_tests(project_root=self.project_path, timeout_seconds=5.0)
        self.assertTrue(result.success)
        self.assertGreaterEqual(result.passed_count, 1)
        self.assertEqual(result.failed_count, 0)





class TestEndToEndSubprocessVerification(unittest.TestCase):
    """End-to-end integration tests using real Python test suites and RestrictedSubprocessBackend."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_e2e_verify_")
        self.project_path = Path(self.temp_dir)

        # 1. Write student module with buggy function
        self.app_file = self.project_path / "calc.py"
        self.buggy_code = (
            "def divide(a, b):\n"
            "    # Bug: returns addition instead of division\n"
            "    return a + b\n"
        )
        self.app_file.write_text(self.buggy_code, encoding="utf-8")

        # 2. Write student test suite that tests calc.py
        tests_dir = self.project_path / "tests"
        tests_dir.mkdir(parents=True)
        self.test_file = tests_dir / "test_calc.py"
        self.test_file.write_text(
            "import unittest\n"
            "import calc\n\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_divide(self):\n"
            "        self.assertEqual(calc.divide(10, 2), 5)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )

        # 3. Create fix proposal
        self.fixed_code = (
            "def divide(a, b):\n"
            "    # Bug: returns addition instead of division\n"
            "    return a / b\n"
        )
        diff = generate_unified_diff(self.buggy_code, self.fixed_code, "calc.py")
        self.proposal = FixProposal(
            file_path="calc.py",
            line_number=3,
            rule_id="operator-bug",
            original_code="    return a + b",
            suggested_code="    return a / b",
            reason="Fix incorrect arithmetic operator.",
            risks="Low risk.",
            diff=diff,
            can_auto_fix=True,
            manual_review_note=None,
            original_hash=_hash_content(self.buggy_code),
            is_valid_syntax=True,
            suggested_full_code=self.fixed_code,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_e2e_subprocess_verification_resolves_failure(self) -> None:
        # Run real subprocess verification with authorized host execution
        report = verify_fix(
            self.proposal,
            self.project_path,
            user_approved=True,
            allow_unisolated_host_execution=True,
            revert_after_verification=True,
        )

        self.assertEqual(report.status, "verified")
        self.assertEqual(report.resolution_status, "fully_resolved")
        self.assertEqual(len(report.fixed_tests), 1)
        self.assertIn("test_divide", report.fixed_tests[0])
        self.assertEqual(len(report.persistent_failures), 0)
        self.assertEqual(len(report.new_failures), 0)
        self.assertTrue(report.rolled_back)
        # Check original file preserved
        self.assertEqual(self.app_file.read_text(encoding="utf-8"), self.buggy_code)

    def test_subprocess_timeout_enforcement(self) -> None:
        # Add infinite loop test
        infinite_test = self.project_path / "tests" / "test_hang.py"
        infinite_test.write_text(
            "import unittest\n"
            "import time\n"
            "class TestHang(unittest.TestCase):\n"
            "    def test_infinite(self):\n"
            "        time.sleep(30)\n",
            encoding="utf-8",
        )

        backend = RestrictedSubprocessBackend()
        result = backend.run_tests(
            project_root=self.project_path,
            timeout_seconds=1.0,
        )

        self.assertTrue(result.timed_out)
        self.assertFalse(result.success)
        self.assertIn("timed out after 1.0 seconds", str(result.error_message))


if __name__ == "__main__":
    unittest.main()
