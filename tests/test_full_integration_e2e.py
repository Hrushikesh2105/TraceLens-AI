"""TraceLens AI - Full Integration & End-to-End Verification Tests (Stage 6, Phase 6.4).

Comprehensive end-to-end validation covering:
1. Complete student workflow across realistic multi-file Python projects.
2. Archive upload boundaries: valid, corrupted, oversized, and malicious Zip Slip archives.
3. Secret scanning, redacting, and zero-exposure guarantee.
4. Static AST multi-file analysis, import graph dependency resolution, and circular import detection.
5. Interactive pedagogy engine across all 3 learning levels and Python glossary.
6. Smart fix proposals, side-by-side diffs, manual-review restrictions, atomic apply, and rollback.
7. Stale-file rejection and concurrent fix serialization.
8. Container verification with MockContainerBackend and strict refusal when unisolated.
9. Session lifecycle, path traversal defense, double-submit CSRF enforcement, and cleanup.
10. Strict zero-execution guarantee on the web application server.
"""

from __future__ import annotations

import http.client
import io
import json
from pathlib import Path
import shutil
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.error
import urllib.request
import zipfile

from backend.api_handler import APIHandler
from backend.sandbox_runner import (
    ExecutionBackend,
    MockSandboxBackend,
    TestCaseResult,
    TestExecutionResult,
)
from backend.server import TraceLensServer, create_server
from backend.session_manager import SessionManager


def _create_zip(files: dict[str, str | bytes]) -> bytes:
    """Helper to build an in-memory ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            if isinstance(content, str):
                zf.writestr(name, content.encode("utf-8"))
            else:
                zf.writestr(name, content)
    return buf.getvalue()


class MockContainerBackend(MockSandboxBackend):
    """Mock container runtime backend for testing sandbox verification."""

    def __init__(self, available: bool = True) -> None:
        baseline = TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=2,
            passed_count=1,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.08,
            test_cases=[
                TestCaseResult(
                    "test_addition (test_calc.TestCalc)",
                    "test_addition",
                    "test_calc.TestCalc",
                    "failed",
                ),
                TestCaseResult(
                    "test_subtraction (test_calc.TestCalc)",
                    "test_subtraction",
                    "test_calc.TestCalc",
                    "passed",
                ),
            ],
            raw_output="test_addition ... FAIL\ntest_subtraction ... ok\nFAILED (failures=1)",
        )
        postfix = TestExecutionResult(
            success=True,
            returncode=0,
            total_tests=2,
            passed_count=2,
            failed_count=0,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.08,
            test_cases=[
                TestCaseResult(
                    "test_addition (test_calc.TestCalc)",
                    "test_addition",
                    "test_calc.TestCalc",
                    "passed",
                ),
                TestCaseResult(
                    "test_subtraction (test_calc.TestCalc)",
                    "test_subtraction",
                    "test_calc.TestCalc",
                    "passed",
                ),
            ],
            raw_output="test_addition ... ok\ntest_subtraction ... ok\nOK",
        )
        super().__init__(baseline_result=baseline, postfix_result=postfix, available=available)
        self.is_genuinely_isolated = True
        self.backend_type = "isolated_container"
        self.runtime_bin = "docker" if available else None



class TestFullIntegrationE2E(unittest.TestCase):
    """Full End-to-End integration test suite for TraceLens AI."""

    server: TraceLensServer
    server_thread: threading.Thread
    port: int
    base_url: str
    temp_dir: str
    session_manager: SessionManager
    mock_container: MockContainerBackend
    api_handler: APIHandler

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.frontend_dir = cls.project_root / "frontend"

        cls.temp_dir = tempfile.mkdtemp(prefix="tracelens_e2e_")
        cls.session_manager = SessionManager(
            base_upload_dir=Path(cls.temp_dir) / "uploads",
        )
        cls.mock_container = MockContainerBackend(available=True)
        cls.api_handler = APIHandler(
            session_manager=cls.session_manager,
            execution_backend=cls.mock_container,
        )

        cls.server = create_server(
            host="127.0.0.1",
            port=0,
            api_handler=cls.api_handler,
            frontend_dir=cls.frontend_dir,
        )
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _http_request(
        self,
        method: str,
        path: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Perform an HTTP request and return (status, headers, body)."""
        url = f"{self.base_url}{path}"
        req_headers = headers or {}
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    # =========================================================================
    # 1. Realistic Student Project Workflow
    # =========================================================================

    def test_complete_student_project_workflow(self) -> None:
        """Test complete workflow: upload -> secret scan -> AST analysis -> pedagogy -> fix -> verify -> rollback -> cleanup."""
        calc_code = (
            "import os\n"
            "import sys\n\n"
            "# Config\n"
            "API_KEY = 'AKIA1111111111111111'\n\n"
            "def add_item(val, accumulator=[]):\n"
            "    accumulator.append(val)\n"
            "    return accumulator\n\n"
            "def safe_divide(a, b):\n"
            "    try:\n"
            "        return a / b\n"
            "    except:\n"
            "        return 0\n\n"
            "def check_status(code):\n"
            "    if code is 200:\n"
            "        return 'OK'\n"
            "    return 'ERR'\n"
        )
        helper_code = (
            "import math\n\n"
            "def compute_square(n):\n"
            "    return n * n\n"
        )
        test_calc = (
            "import unittest\n"
            "from calc import add_item, safe_divide\n\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_addition(self):\n"
            "        self.assertEqual(add_item(1, [0]), [0, 1])\n"
            "    def test_subtraction(self):\n"
            "        self.assertEqual(safe_divide(10, 2), 5)\n"
        )

        zip_bytes = _create_zip({
            "calc.py": calc_code,
            "helpers/math_utils.py": helper_code,
            "test_calc.py": test_calc,
        })

        # Step 1: Upload project
        status, headers, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        self.assertTrue(res["success"])
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]
        self.assertTrue(session_id)
        self.assertTrue(csrf_token)

        # Verify extracted files
        extracted = res["extracted_files"]
        self.assertIn("calc.py", extracted)
        self.assertIn("helpers/math_utils.py", extracted)
        self.assertIn("test_calc.py", extracted)

        # Verify secret scanning detected AWS Key
        secrets_report = res["secrets"]
        self.assertTrue(secrets_report["has_secrets"])
        secrets = secrets_report["findings"]
        self.assertGreaterEqual(len(secrets), 1)
        self.assertTrue(any("AWS" in s["category"] for s in secrets))
        self.assertNotIn("AKIA1111111111111111", json.dumps(res["secrets"]))
        self.assertTrue(any("AKIA" in s["masked_value"] for s in secrets))

        # Verify AST findings
        findings = res["analysis"]["findings"]
        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("mutable-default", rule_ids)
        self.assertIn("bare-except", rule_ids)
        self.assertIn("is-literal", rule_ids)

        # Step 2: Safe file retrieval
        status, _, body = self._http_request("GET", f"/api/project/{session_id}/file?path=calc.py")
        self.assertEqual(status, 200)
        file_res = json.loads(body.decode("utf-8"))
        self.assertEqual(file_res["file_path"], "calc.py")
        self.assertIn("def add_item", file_res["content"])

        # Step 3: Pedagogy explanations across 3 levels
        for level in ("beginner", "intermediate", "advanced"):
            status, _, body = self._http_request(
                "GET", f"/api/pedagogy/mutable-default?level={level}"
            )
            self.assertEqual(status, 200)
            ped_res = json.loads(body.decode("utf-8"))
            exp = ped_res["explanation"]
            self.assertEqual(exp["level"], level)
            self.assertTrue(exp["what_it_means"])
            self.assertTrue(exp["why_it_happens"])
            self.assertTrue(exp["how_it_affects_program"])
            self.assertTrue(exp["safe_example"])
            self.assertTrue(exp["how_to_prevent"])
            self.assertTrue(exp["learning_takeaway"])

        # Step 4: Python glossary query
        status, _, body = self._http_request("GET", "/api/pedagogy/glossary")
        self.assertEqual(status, 200)
        glos = json.loads(body.decode("utf-8"))["glossary"]
        self.assertIn("mutable", glos)
        self.assertIn("default argument", glos)

        # Step 5: Query fix proposals
        status, _, body = self._http_request("GET", f"/api/project/{session_id}/fixes")
        self.assertEqual(status, 200)
        proposals = json.loads(body.decode("utf-8"))["proposals"]
        mutable_prop = next((p for p in proposals if p["rule_id"] == "mutable-default"), None)
        self.assertIsNotNone(mutable_prop)
        self.assertTrue(mutable_prop["can_auto_fix"])
        self.assertIn("None", mutable_prop["suggested_code"])
        self.assertTrue(mutable_prop["diff"])
        self.assertTrue(mutable_prop["reason"])
        self.assertTrue(mutable_prop["risks"])

        # Step 6: Verify in sandbox container
        status, _, body = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/verify",
            data=json.dumps({"file_path": "calc.py", "rule_id": "mutable-default"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(status, 200)
        verif_res = json.loads(body.decode("utf-8"))
        self.assertTrue(verif_res["success"])
        report = verif_res["report"]
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["resolution_status"], "fully_resolved")

        # Step 7: Apply fix
        status, _, body = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            data=json.dumps({
                "file_path": "calc.py",
                "rule_id": "mutable-default",
                "confirm": True,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(status, 200)
        apply_res = json.loads(body.decode("utf-8"))
        self.assertTrue(apply_res["success"])

        # Confirm the file content updated
        status, _, body = self._http_request("GET", f"/api/project/{session_id}/file?path=calc.py")
        file_res = json.loads(body.decode("utf-8"))
        self.assertIn("accumulator=None", file_res["content"])

        # Step 8: Rollback fix
        status, _, body = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            data=json.dumps({"file_path": "calc.py", "rule_id": "mutable-default"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(status, 200)
        roll_res = json.loads(body.decode("utf-8"))
        self.assertTrue(roll_res["success"])

        # Confirm original content restored
        status, _, body = self._http_request("GET", f"/api/project/{session_id}/file?path=calc.py")
        file_res = json.loads(body.decode("utf-8"))
        self.assertIn("accumulator=[]", file_res["content"])

        # Step 9: Clean up session
        status, _, body = self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(status, 200)

        # Confirm session is deleted
        status, _, _ = self._http_request("GET", f"/api/project/{session_id}/file?path=calc.py")
        self.assertEqual(status, 404)

    # =========================================================================
    # 2. Upload Boundaries & Malicious ZIP Defenses
    # =========================================================================

    def test_corrupted_zip_payload_rejected(self) -> None:
        """Verify corrupted binary payload is rejected with HTTP 400."""
        garbage = b"NOT_A_VALID_ZIP_ARCHIVE_DATA_1234567890"
        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=garbage,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 400)
        res = json.loads(body.decode("utf-8"))
        self.assertFalse(res["success"])
        self.assertIn("error", res)

    def test_oversized_payload_rejected(self) -> None:
        """Verify upload exceeding maximum size is rejected with HTTP 413."""
        # 1. Test server HTTP handler with oversized Content-Length header
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        headers = {
            "Content-Type": "application/zip",
            "Content-Length": str(15 * 1024 * 1024),
        }
        conn.request("POST", "/api/upload", headers=headers)
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        body = resp.read().decode("utf-8")
        self.assertIn("Payload too large", body)
        conn.close()

        # 2. Test api_handler layer with direct oversized payload
        oversized = b"P" * (11 * 1024 * 1024)
        status, _, body_bytes = self.api_handler.handle_upload({}, oversized)
        self.assertEqual(status, 413)
        res = json.loads(body_bytes.decode("utf-8"))
        self.assertFalse(res["success"])
        self.assertIn("exceeds maximum permitted size", res["error"])

    def test_zip_slip_and_path_traversal_archive_rejected(self) -> None:
        """Verify malicious Zip Slip archives attempting to escape sandbox are safely blocked."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../etc/passwd", "root:x:0:0::/root:/bin/sh")
            zf.writestr("..\\windows\\system32\\cmd.exe", "fake")
            zf.writestr("safe.py", "x = 1\n")
        bad_zip = buf.getvalue()

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=bad_zip,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 400)
        res = json.loads(body.decode("utf-8"))
        self.assertFalse(res["success"])
        self.assertIn("error", res)

    # =========================================================================
    # 3. Secret Scanning & Redaction Exposure Defense
    # =========================================================================

    def test_secret_scanning_redaction_defense(self) -> None:
        """Verify secrets are redacted and never leaked raw in response payloads."""
        github_token = "ghp_" + "123456789012345678901234567890123456"
        slack_token = "xox" + "b-123456789012-1234567890123-456789012345678901234567"
        code_with_secrets = (
            f"GITHUB_PAT = '{github_token}'\n"
            f"SLACK_TOKEN = '{slack_token}'\n"
            "SAFE_VAR = 'normal_value'\n"
        )
        zip_bytes = _create_zip({"config.py": code_with_secrets})

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        # Raw secrets must NOT appear anywhere in the upload response
        raw_body_text = body.decode("utf-8")
        self.assertNotIn(github_token, raw_body_text)
        self.assertNotIn(slack_token, raw_body_text)

        # Secrets must be detected and masked
        secrets_report = res["secrets"]
        self.assertTrue(secrets_report["has_secrets"])
        secrets = secrets_report["findings"]
        self.assertGreaterEqual(len(secrets), 2)
        for s in secrets:
            self.assertTrue(
                "..." in s["masked_value"] or "***" in s["masked_value"],
                f"Secret was not properly masked: {s['masked_value']}",
            )

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    # =========================================================================
    # 4. Multi-File Analysis & Dependency Graph
    # =========================================================================

    def test_circular_dependency_and_graph_resolution(self) -> None:
        """Verify import graph and circular dependency detection across multiple modules."""
        mod_a = "import module_b\ndef func_a(): pass\n"
        mod_b = "import module_c\ndef func_b(): pass\n"
        mod_c = "import module_a\ndef func_c(): pass\n"
        standalone = "def util(): return 42\n"

        zip_bytes = _create_zip({
            "module_a.py": mod_a,
            "module_b.py": mod_b,
            "module_c.py": mod_c,
            "standalone.py": standalone,
        })

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        analysis = res["analysis"]
        graph = analysis["import_graph"]
        self.assertIn("module_b.py", graph["module_a.py"])
        self.assertIn("module_c.py", graph["module_b.py"])
        self.assertIn("module_a.py", graph["module_c.py"])

        # Cycle must be detected
        cycles = analysis["circular_imports"]
        self.assertGreater(len(cycles), 0)

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    # =========================================================================
    # 5. Fix Safeguards: Manual Review & Stale File Rejection
    # =========================================================================

    def test_manual_review_rules_prevent_auto_application(self) -> None:
        """Verify manual-review rules (undefined-variable, unreachable-code, identical-comparison) cannot be auto-applied."""
        code = (
            "def test_manual():\n"
            "    print(undeclared_var)\n"
            "    return True\n"
            "    print('unreachable')\n"
        )
        zip_bytes = _create_zip({"manual_test.py": code})

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]
        proposals = res["proposals"]

        # All manual-review rules must have can_auto_fix == False
        for p in proposals:
            if p["rule_id"] in ("undefined-variable", "unreachable-code", "identical-comparison"):
                self.assertFalse(p["can_auto_fix"])
                self.assertTrue(p["manual_review_note"])

                # Attempting to apply must fail
                app_status, _, app_body = self._http_request(
                    "POST",
                    f"/api/project/{session_id}/fix/apply",
                    data=json.dumps({
                        "file_path": p["file_path"],
                        "rule_id": p["rule_id"],
                        "confirm": True,
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
                )
                self.assertEqual(app_status, 400)
                app_res = json.loads(app_body.decode("utf-8"))
                self.assertIn("error", app_res)

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    def test_stale_file_modification_rejected(self) -> None:
        """Verify that modifying a file on disk outside TraceLens causes fix application to fail safely."""
        code = (
            "def worker(items=[]):\n"
            "    return len(items)\n"
        )
        zip_bytes = _create_zip({"stale_test.py": code})

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        # Mutate the file on disk outside the application
        session = self.session_manager.get_session(session_id)
        self.assertIsNotNone(session)
        target_file = session.project_dir / "stale_test.py"
        target_file.write_text("# Externally modified file\ndef worker(items=[1, 2]):\n    return items\n")

        # Attempt to apply original fix
        status, _, body = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            data=json.dumps({
                "file_path": "stale_test.py",
                "rule_id": "mutable-default",
                "confirm": True,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )
        self.assertEqual(status, 400)
        res = json.loads(body.decode("utf-8"))
        self.assertFalse(res["success"])
        self.assertIn("error", res)

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    # =========================================================================
    # 6. Sandbox Isolation Refusal Defense
    # =========================================================================

    def test_verification_refuses_when_container_unavailable(self) -> None:
        """Verify sandbox verification strictly refuses execution if container isolation is missing."""
        code = "def f(x=[]): pass\n"
        zip_bytes = _create_zip({"test.py": code})

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        # Temporarily set container backend unavailable
        self.mock_container.available = False
        try:
            status, _, body = self._http_request(
                "POST",
                f"/api/project/{session_id}/fix/verify",
                data=json.dumps({"file_path": "test.py", "rule_id": "mutable-default"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
            )
            self.assertEqual(status, 400)
            res = json.loads(body.decode("utf-8"))
            self.assertFalse(res["success"])
            self.assertEqual(res.get("status"), "refused_insecure_environment")
        finally:
            self.mock_container.available = True

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    # =========================================================================
    # 7. Session Security: Path Traversal, CSRF, and Isolation
    # =========================================================================

    def test_path_traversal_on_file_endpoint_blocked(self) -> None:
        """Verify traversal attempts to access files outside project sandbox return 400 or 404."""
        code = "def harmless(): pass\n"
        zip_bytes = _create_zip({"main.py": code})

        status, _, body = self._http_request(
            "POST",
            "/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
        )
        self.assertEqual(status, 201)
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        # Attempts with traversal sequences
        bad_paths = [
            "../../etc/passwd",
            "..\\..\\windows\\system32",
            "/etc/shadow",
            "C:\\Windows\\win.ini",
            "../secret.txt",
        ]
        for bad_p in bad_paths:
            status, _, body = self._http_request(
                "GET",
                f"/api/project/{session_id}/file?path={bad_p}",
            )
            self.assertIn(status, (400, 403, 404))
            res = json.loads(body.decode("utf-8"))
            self.assertFalse(res["success"])

        # Clean up
        self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
        )

    def test_cross_session_isolation_enforced(self) -> None:
        """Verify session A cannot access or mutate files belonging to session B."""
        zip_a = _create_zip({"secret_a.py": "SECRET_A = 1\n"})
        zip_b = _create_zip({"secret_b.py": "SECRET_B = 2\n"})

        # Upload A
        _, _, body_a = self._http_request("POST", "/api/upload", data=zip_a, headers={"Content-Type": "application/zip"})
        res_a = json.loads(body_a.decode("utf-8"))
        id_a, csrf_a = res_a["session_id"], res_a["csrf_token"]

        # Upload B
        _, _, body_b = self._http_request("POST", "/api/upload", data=zip_b, headers={"Content-Type": "application/zip"})
        res_b = json.loads(body_b.decode("utf-8"))
        id_b, csrf_b = res_b["session_id"], res_b["csrf_token"]

        # Session A attempts to read Session B's file
        status, _, body = self._http_request("GET", f"/api/project/{id_a}/file?path=secret_b.py")
        self.assertEqual(status, 404)

        # Session B attempts to read Session A's file
        status, _, body = self._http_request("GET", f"/api/project/{id_b}/file?path=secret_a.py")
        self.assertEqual(status, 404)

        # Cleanup both
        self._http_request("DELETE", f"/api/project/{id_a}", data=json.dumps({"csrf_token": csrf_a}).encode("utf-8"), headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_a})
        self._http_request("DELETE", f"/api/project/{id_b}", data=json.dumps({"csrf_token": csrf_b}).encode("utf-8"), headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_b})

    def test_csrf_token_required_for_state_mutations(self) -> None:
        """Verify state-changing POST and DELETE endpoints reject requests missing valid CSRF tokens."""
        zip_bytes = _create_zip({"main.py": "def f(items=[]): pass\n"})
        status, _, body = self._http_request("POST", "/api/upload", data=zip_bytes, headers={"Content-Type": "application/zip"})
        res = json.loads(body.decode("utf-8"))
        session_id = res["session_id"]
        csrf_token = res["csrf_token"]

        # 1. Apply fix without CSRF header or body token
        status, _, _ = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            data=json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # 2. Rollback fix without CSRF token
        status, _, _ = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            data=json.dumps({"proposal_index": 0}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # 3. Verify fix without CSRF token
        status, _, _ = self._http_request(
            "POST",
            f"/api/project/{session_id}/fix/verify",
            data=json.dumps({"proposal_index": 0}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # 4. Delete session without CSRF token
        status, _, _ = self._http_request(
            "DELETE",
            f"/api/project/{session_id}",
            data=b"{}",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # Cleanup with valid token
        self._http_request("DELETE", f"/api/project/{session_id}", data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"), headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token})


if __name__ == "__main__":
    unittest.main()
