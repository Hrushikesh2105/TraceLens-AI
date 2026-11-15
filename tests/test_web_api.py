"""TraceLens AI - Unit and Integration Tests for Web API & Session Manager (Stage 6, Phase 6.1).

Validates:
- Session isolation, unpredictable IDs, and CSRF token generation.
- Path traversal defense on session paths and static file serving.
- Multipart and binary ZIP upload streaming with 10 MB size limits.
- Pre-flight secret scanning and AST project analysis integration.
- Safe file viewing.
- Pedagogy engine endpoints and glossary.
- Smart fix proposals, atomic application, and rollback via API.
- Rejection of unisolated host execution for sandbox verification without container runtime.
- Mock container execution verification.
- Server security headers and strict localhost binding.
- Thread-safe session locking during concurrent operations.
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
import unittest
from unittest.mock import MagicMock
import urllib.request
import zipfile

from backend.api_handler import APIHandler
from backend.fix_preview import FixProposal
from backend.sandbox_runner import ExecutionBackend, TestExecutionResult, VerificationReport
from backend.server import TraceLensServer, create_server
from backend.session_manager import ProjectSession, SessionManager


def _create_test_zip(files: dict[str, str]) -> bytes:
    """Helper to create an in-memory ZIP archive from a dictionary of relative paths and code."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


class MockContainerBackend(ExecutionBackend):
    """Mock container backend that simulates Docker/Podman availability for testing."""

    def __init__(self, should_succeed: bool = True, available: bool = True) -> None:
        self.should_succeed = should_succeed
        self.available = available
        self.runtime_bin = "/usr/bin/docker"
        self.backend_type = "container_docker"
        self.is_genuinely_isolated = True

    def is_available(self) -> bool:
        return self.available

    def run_tests(
        self,
        project_root: Path,
        test_command: list[str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> TestExecutionResult:
        if self.should_succeed:
            return TestExecutionResult(
                success=True,
                returncode=0,
                total_tests=1,
                passed_count=1,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.05,
                timed_out=False,
                raw_output="test_ok (test.TestSample) ... ok\n\n----------------------------------------------------------------------\nRan 1 test in 0.050s\n\nOK",
            )
        return TestExecutionResult(
            success=False,
            returncode=1,
            total_tests=1,
            passed_count=0,
            failed_count=1,
            error_count=0,
            skipped_count=0,
            duration_seconds=0.05,
            timed_out=False,
            raw_output="test_fail (test.TestSample) ... FAIL\n\n======================================================================\nFAIL: test_fail\n----------------------------------------------------------------------\nAssertionError",
        )


class TestSessionManager(unittest.TestCase):
    """Unit tests for ProjectSession and SessionManager."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_sess_test_")
        self.manager = SessionManager(base_upload_dir=self.temp_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_create_session_tokens_and_isolation(self) -> None:
        session = self.manager.create_session()
        self.assertIsInstance(session, ProjectSession)
        self.assertEqual(len(session.session_id), 32)
        self.assertEqual(len(session.csrf_token), 48)
        self.assertTrue(session.project_dir.exists())
        self.assertTrue(session.project_dir.is_dir())
        self.assertEqual(self.manager.get_active_session_count(), 1)

    def test_get_session_rejects_invalid_and_traversal_ids(self) -> None:
        session = self.manager.create_session()
        # Valid retrieval
        retrieved = self.manager.get_session(session.session_id)
        self.assertEqual(retrieved, session)

        # None / empty
        self.assertIsNone(self.manager.get_session(None))
        self.assertIsNone(self.manager.get_session(""))

        # Non-hex or malicious path traversal in session_id
        self.assertIsNone(self.manager.get_session("../../etc/passwd"))
        self.assertIsNone(self.manager.get_session("not-a-valid-hex-token-123456789"))
        self.assertIsNone(self.manager.get_session("12345"))

    def test_csrf_token_validation(self) -> None:
        session = self.manager.create_session()
        self.assertTrue(self.manager.validate_csrf(session, session.csrf_token))
        self.assertFalse(self.manager.validate_csrf(session, "wrong_token"))
        self.assertFalse(self.manager.validate_csrf(session, None))
        self.assertFalse(self.manager.validate_csrf(session, ""))

    def test_safe_resolve_path_prevents_traversal(self) -> None:
        session = self.manager.create_session()
        safe_file = session.project_dir / "module.py"
        safe_file.write_text("x = 1", encoding="utf-8")

        # Valid relative path
        resolved = self.manager.safe_resolve_path(session, "module.py")
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved, safe_file.resolve())

        # Subdirectory relative path
        subdir = session.project_dir / "pkg"
        subdir.mkdir()
        subfile = subdir / "sub.py"
        subfile.write_text("y = 2", encoding="utf-8")
        resolved_sub = self.manager.safe_resolve_path(session, "pkg/sub.py")
        self.assertIsNotNone(resolved_sub)
        self.assertEqual(resolved_sub, subfile.resolve())

        # Path traversal escapes
        self.assertIsNone(self.manager.safe_resolve_path(session, "../module.py"))
        self.assertIsNone(self.manager.safe_resolve_path(session, "../../etc/passwd"))
        self.assertIsNone(self.manager.safe_resolve_path(session, "..\\..\\Windows\\win.ini"))
        self.assertIsNone(self.manager.safe_resolve_path(session, "C:/Windows/win.ini"))
        self.assertIsNone(self.manager.safe_resolve_path(session, ""))

    def test_delete_and_expired_session_cleanup(self) -> None:
        session1 = self.manager.create_session()
        session2 = self.manager.create_session()
        self.assertEqual(self.manager.get_active_session_count(), 2)

        # Delete session1
        self.assertTrue(self.manager.delete_session(session1.session_id))
        self.assertIsNone(self.manager.get_session(session1.session_id))
        self.assertFalse(session1.project_dir.exists())
        self.assertEqual(self.manager.get_active_session_count(), 1)

        # Cleanup expired sessions
        session2.last_active = time.time() - 5000.0
        cleaned = self.manager.cleanup_expired_sessions(max_age_seconds=3600.0)
        self.assertEqual(cleaned, 1)
        self.assertEqual(self.manager.get_active_session_count(), 0)


class TestAPIHandlerEndpoints(unittest.TestCase):
    """Integration tests for all REST API endpoints dispatched by APIHandler."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_api_test_")
        self.manager = SessionManager(base_upload_dir=self.temp_dir)
        self.api = APIHandler(session_manager=self.manager)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_system_status(self) -> None:
        status, headers, body = self.api.dispatch("GET", "/api/system/status", {}, b"")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["status"], "online")
        self.assertIn("active_sessions", data)
        self.assertIn("container_isolation_available", data)

    def test_upload_valid_project_and_initial_analysis(self) -> None:
        sample_code = (
            "import os  # unused-import\n"
            "def calculate(items=[]):  # mutable-default\n"
            "    try:\n"
            "        x = 10\n"
            "    except:  # bare-except\n"
            "        pass\n"
            "    if x is 10:  # is-literal\n"
            "        return True\n"
            "    return False\n"
        )
        zip_bytes = _create_test_zip({"main.py": sample_code})

        headers = {"Content-Type": "application/zip"}
        status, headers_out, body = self.api.dispatch("POST", "/api/upload", headers, zip_bytes)

        self.assertEqual(status, 201)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        session_id = data["session_id"]
        csrf_token = data["csrf_token"]
        self.assertEqual(len(session_id), 32)
        self.assertEqual(len(csrf_token), 48)
        self.assertIn("main.py", data["extracted_files"])

        # Check analysis and secrets in response
        analysis = data["analysis"]
        self.assertTrue(analysis["success"])
        self.assertGreater(len(analysis["findings"]), 0)
        proposals = data["proposals"]
        self.assertGreater(len(proposals), 0)

    def test_upload_multipart_form_data(self) -> None:
        sample_code = "def foo():\n    return 42\n"
        zip_bytes = _create_test_zip({"app.py": sample_code})

        boundary = "----TestBoundaryTraceLens123"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="project.zip"\r\n'
            f"Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8") + zip_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        status, headers_out, body = self.api.dispatch("POST", "/api/upload", headers, body)
        self.assertEqual(status, 201)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertIn("app.py", data["extracted_files"])

    def test_upload_corrupt_and_non_zip_rejected(self) -> None:
        headers = {"Content-Type": "application/zip"}
        status, _, body = self.api.dispatch("POST", "/api/upload", headers, b"not a valid zip file content")
        self.assertEqual(status, 400)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertIn("not a valid ZIP archive", data["error"])
        # Ensure no dangling session directory
        self.assertEqual(self.manager.get_active_session_count(), 0)

    def test_upload_exceeding_size_limit_rejected(self) -> None:
        oversized = b"x" * (10 * 1024 * 1024 + 10)
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, oversized)
        self.assertEqual(status, 413)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertIn("exceeds maximum permitted size", data["error"])

    def test_get_analysis_and_refresh(self) -> None:
        zip_bytes = _create_test_zip({"test.py": "x = 1\n"})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        session_id = json.loads(body.decode("utf-8"))["session_id"]

        # GET /api/project/<id>/analysis
        status, _, body = self.api.dispatch("GET", f"/api/project/{session_id}/analysis", {}, b"")
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["session_id"], session_id)
        self.assertIn("findings", data["analysis"])

        # Refresh
        status, _, body = self.api.dispatch(
            "GET", f"/api/project/{session_id}/analysis?refresh=true", {}, b""
        )
        self.assertEqual(status, 200)

        # Unknown session
        status, _, _ = self.api.dispatch("GET", "/api/project/00000000000000000000000000000000/analysis", {}, b"")
        self.assertEqual(status, 404)

    def test_get_file_safely_and_path_traversal_rejection(self) -> None:
        zip_bytes = _create_test_zip({"src/hello.py": "print('hello world')\n"})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        session_id = json.loads(body.decode("utf-8"))["session_id"]

        # Valid file
        status, _, body = self.api.dispatch(
            "GET", f"/api/project/{session_id}/file?path=src/hello.py", {}, b""
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["content"], "print('hello world')\n")

        # Missing path
        status, _, _ = self.api.dispatch("GET", f"/api/project/{session_id}/file", {}, b"")
        self.assertEqual(status, 400)

        # Nonexistent file
        status, _, _ = self.api.dispatch(
            "GET", f"/api/project/{session_id}/file?path=missing.py", {}, b""
        )
        self.assertEqual(status, 404)

        # Path traversal escape
        status, _, body = self.api.dispatch(
            "GET", f"/api/project/{session_id}/file?path=../../etc/passwd", {}, b""
        )
        self.assertEqual(status, 403)
        self.assertIn("Access denied", json.loads(body.decode("utf-8"))["error"])

    def test_pedagogy_endpoints(self) -> None:
        # GET /api/pedagogy/mutable-default?level=beginner
        status, _, body = self.api.dispatch(
            "GET", "/api/pedagogy/mutable-default?level=beginner", {}, b""
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertEqual(data["explanation"]["rule_id"], "mutable-default")
        self.assertEqual(data["explanation"]["level"], "beginner")
        self.assertIn("what_it_means", data["explanation"])

        # GET /api/pedagogy/glossary
        status, _, body = self.api.dispatch("GET", "/api/pedagogy/glossary", {}, b"")
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertIn("scope", data["glossary"])
        self.assertIn("mutable", data["glossary"])

    def test_apply_fix_requires_csrf_and_confirmation(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_test_zip({"check.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # Missing CSRF
        payload = json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8")
        status, _, body = self.api.dispatch(
            "POST", f"/api/project/{session_id}/fix/apply", {}, payload
        )
        self.assertEqual(status, 403)
        self.assertIn("CSRF", json.loads(body.decode("utf-8"))["error"])

        # Wrong CSRF
        status, _, body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": "bad_token"},
            payload,
        )
        self.assertEqual(status, 403)

        # Missing confirm=True
        unconfirmed = json.dumps({"csrf_token": csrf_token, "proposal_index": 0, "confirm": False}).encode("utf-8")
        status, _, body = self.api.dispatch(
            "POST", f"/api/project/{session_id}/fix/apply", {}, unconfirmed
        )
        self.assertEqual(status, 400)
        self.assertIn("confirmation", json.loads(body.decode("utf-8"))["error"])

        # Valid apply via header
        valid_payload = json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8")
        status, _, body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            valid_payload,
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertTrue(data["result"]["success"])

        # Verify file content modified and backup created
        session = self.manager.get_session(session_id)
        assert session is not None
        modified_content = (session.project_dir / "check.py").read_text(encoding="utf-8")
        self.assertIn("==", modified_content)
        self.assertTrue((session.project_dir / "check.py.bak").exists())

    def test_rollback_fix_requires_csrf(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_test_zip({"check.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # Apply fix first
        self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8"),
        )

        # Rollback without CSRF
        rb_payload = json.dumps({"proposal_index": 0}).encode("utf-8")
        status, _, _ = self.api.dispatch(
            "POST", f"/api/project/{session_id}/fix/rollback", {}, rb_payload
        )
        self.assertEqual(status, 403)

        # Rollback with valid CSRF in body
        rb_valid = json.dumps({"proposal_index": 0, "csrf_token": csrf_token}).encode("utf-8")
        status, _, body = self.api.dispatch(
            "POST", f"/api/project/{session_id}/fix/rollback", {}, rb_valid
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])

        # Check restored content
        session = self.manager.get_session(session_id)
        assert session is not None
        restored = (session.project_dir / "check.py").read_text(encoding="utf-8")
        self.assertIn("is 42", restored)

    def test_verify_fix_refuses_unisolated_host_execution(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_test_zip({"check.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # By default, without a container runtime on host, verification must be REFUSED
        mock_unavailable_backend = MockContainerBackend(available=False)
        api_strict = APIHandler(session_manager=self.manager, execution_backend=mock_unavailable_backend)

        verify_payload = json.dumps({"proposal_index": 0, "csrf_token": csrf_token}).encode("utf-8")
        status, _, body = api_strict.dispatch(
            "POST", f"/api/project/{session_id}/fix/verify", {}, verify_payload
        )
        self.assertEqual(status, 400)
        data = json.loads(body.decode("utf-8"))
        self.assertFalse(data["success"])
        self.assertEqual(data["status"], "refused_insecure_environment")
        self.assertIn("Host execution is strictly disabled", data["error"])

    def test_verify_fix_with_mock_container_backend(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_test_zip({"check.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # Configure mock isolated container backend
        mock_backend = MockContainerBackend(should_succeed=True)
        api_with_container = APIHandler(session_manager=self.manager, execution_backend=mock_backend)

        verify_payload = json.dumps({"proposal_index": 0, "csrf_token": csrf_token}).encode("utf-8")
        status, _, body = api_with_container.dispatch(
            "POST", f"/api/project/{session_id}/fix/verify", {}, verify_payload
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        self.assertIn("report", data)
        self.assertIn("resolution_status", data["report"])
        self.assertIn("summary", data["report"])

    def test_delete_session_endpoint(self) -> None:
        zip_bytes = _create_test_zip({"a.py": "x=1\n"})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # Missing CSRF
        status, _, _ = self.api.dispatch("DELETE", f"/api/project/{session_id}", {}, b"")
        self.assertEqual(status, 403)

        # Valid CSRF
        del_payload = json.dumps({"csrf_token": csrf_token}).encode("utf-8")
        status, _, body = self.api.dispatch(
            "DELETE", f"/api/project/{session_id}", {}, del_payload
        )
        self.assertEqual(status, 200)
        self.assertIsNone(self.manager.get_session(session_id))


class TestTraceLensServer(unittest.TestCase):
    """End-to-end HTTP integration tests for TraceLensServer."""

    server: TraceLensServer
    server_thread: threading.Thread
    port: int
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.mkdtemp(prefix="tracelens_http_test_")
        cls.frontend_dir = Path(cls.temp_dir) / "frontend"
        cls.frontend_dir.mkdir(parents=True, exist_ok=True)
        (cls.frontend_dir / "index.html").write_text("<!DOCTYPE html><html><body>Frontend UI</body></html>", encoding="utf-8")
        (cls.frontend_dir / "style.css").write_text("body { background: #1e1e2e; }", encoding="utf-8")

        cls.session_manager = SessionManager(base_upload_dir=Path(cls.temp_dir) / "uploads")
        cls.api_handler = APIHandler(session_manager=cls.session_manager)

        # Bind to port 0 for an ephemeral OS-assigned port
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

    def test_bind_0000_strictly_forbidden(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            create_server(host="0.0.0.0", port=8000)
        self.assertIn("strictly forbidden", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx2:
            create_server(host="::", port=8000)
        self.assertIn("strictly forbidden", str(ctx2.exception))

    def test_security_headers_present_on_all_responses(self) -> None:
        req = urllib.request.Request(f"{self.base_url}/api/system/status")
        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            self.assertEqual(resp.status, 200)
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(headers.get("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
            self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

    def test_static_asset_serving(self) -> None:
        # GET /
        with urllib.request.urlopen(f"{self.base_url}/") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("Frontend UI", resp.read().decode("utf-8"))

        # GET /style.css
        with urllib.request.urlopen(f"{self.base_url}/style.css") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("1e1e2e", resp.read().decode("utf-8"))

        # 404 for missing static asset
        try:
            urllib.request.urlopen(f"{self.base_url}/nonexistent.js")
            self.fail("Expected 404 HTTPError")
        except urllib.error.HTTPError as err:
            self.assertEqual(err.code, 404)

        # Path traversal on static asset rejected
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("GET", "/../../../etc/passwd")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        conn.close()

    def test_oversized_payload_header_rejected_with_413(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        headers = {
            "Content-Type": "application/zip",
            "Content-Length": str(15 * 1024 * 1024),  # 15 MB
        }
        conn.request("POST", "/api/upload", headers=headers)
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        body = resp.read().decode("utf-8")
        self.assertIn("Payload too large", body)
        conn.close()


class TestConcurrencyAndLocks(unittest.TestCase):
    """Verify thread-safety and concurrency controls per session."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_concurrency_")
        self.manager = SessionManager(base_upload_dir=self.temp_dir)
        self.api = APIHandler(session_manager=self.manager)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_concurrent_fix_operations_serialized_safely(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_test_zip({"concurrent.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        results: list[int] = []
        errors: list[str] = []

        def worker() -> None:
            st, _, b = self.api.dispatch(
                "POST",
                f"/api/project/{session_id}/fix/apply",
                {"X-CSRF-Token": csrf_token},
                json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8"),
            )
            results.append(st)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # One thread should successfully apply the fix (200), while subsequent attempts
        # will either find stale hash, finding already resolved, or index out of range (400 / 404),
        # but NEVER crash the server or corrupt file state.
        self.assertEqual(len(results), 5)
        self.assertIn(200, results)


if __name__ == "__main__":
    unittest.main()
