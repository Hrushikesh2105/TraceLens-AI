"""TraceLens AI - Frontend Dashboard Tests (Stage 6, Phase 6.2).

Validates:
- Real HTTP serving of frontend/index.html, frontend/css/style.css, and frontend/js/app.js.
- Mandatory security headers applied on all frontend static assets.
- Traversal protection on static paths (escapes returning 403 Forbidden).
- Zero unsafe innerHTML usage in app.js (XSS prevention audit).
- Safe rendering and handling of projects with malicious filenames and HTML-like source text.
"""

from __future__ import annotations

import http.client
import io
import json
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
import unittest
import urllib.request
import zipfile

from backend.api_handler import APIHandler
from backend.server import TraceLensServer, create_server
from backend.session_manager import SessionManager


def _create_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


class TestFrontendDashboard(unittest.TestCase):
    """End-to-end tests for Phase 6.2 Frontend Web Dashboard."""

    server: TraceLensServer
    server_thread: threading.Thread
    port: int
    base_url: str
    frontend_dir: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.project_root = Path(__file__).resolve().parent.parent
        cls.frontend_dir = cls.project_root / "frontend"

        cls.temp_dir = tempfile.mkdtemp(prefix="tracelens_fe_test_")
        cls.session_manager = SessionManager(base_upload_dir=Path(cls.temp_dir) / "uploads")
        cls.api_handler = APIHandler(session_manager=cls.session_manager)

        # Bind to port 0 for ephemeral OS-assigned port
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

    def test_frontend_files_exist(self) -> None:
        self.assertTrue((self.frontend_dir / "index.html").is_file())
        self.assertTrue((self.frontend_dir / "css" / "style.css").is_file())
        self.assertTrue((self.frontend_dir / "js" / "app.js").is_file())

    def test_serve_index_html_with_security_headers(self) -> None:
        req = urllib.request.Request(f"{self.base_url}/")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            headers = dict(resp.headers)
            content = resp.read().decode("utf-8")

            # Content-Type
            self.assertIn("text/html", headers.get("Content-Type", ""))

            # Security Headers
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(headers.get("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
            self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

            # Key HTML Components
            self.assertIn("TraceLens AI", content)
            self.assertIn("Learning Mode", content)
            self.assertIn("upload-dropzone", content)
            self.assertIn("dashboard-container", content)
            self.assertIn("findings-list", content)
            self.assertIn("code-viewer", content)
            self.assertIn("/css/style.css", content)
            self.assertIn("/js/app.js", content)

    def test_serve_css_stylesheet(self) -> None:
        req = urllib.request.Request(f"{self.base_url}/css/style.css")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            headers = dict(resp.headers)
            content = resp.read().decode("utf-8")

            self.assertIn("text/css", headers.get("Content-Type", ""))
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn(":root", content)
            self.assertIn("--bg-base", content)
            self.assertIn(".dropzone", content)
            self.assertIn(".finding-item", content)

    def test_serve_js_application(self) -> None:
        req = urllib.request.Request(f"{self.base_url}/js/app.js")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            headers = dict(resp.headers)
            content = resp.read().decode("utf-8")

            self.assertTrue(
                "javascript" in headers.get("Content-Type", "") or "text/plain" in headers.get("Content-Type", "")
            )
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("TraceLens AI", content)
            self.assertIn("api.uploadArchive", content)

    def test_static_path_traversal_forbidden(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        # Attempt to escape frontend directory
        conn.request("GET", "/css/../../backend/server.py")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        conn.close()

    def test_xss_audit_no_unsafe_inner_html_assignments(self) -> None:
        """Verify that frontend/js/app.js strictly avoids assigning to innerHTML for untrusted content."""
        js_file = self.frontend_dir / "js" / "app.js"
        source = js_file.read_text(encoding="utf-8")

        # Regex for any assignment to innerHTML: e.g. .innerHTML = ...
        matches = re.findall(r"\.innerHTML\s*=", source)
        self.assertEqual(
            len(matches),
            0,
            f"Found forbidden innerHTML assignment in app.js: {matches}. Use textContent or DOM creation nodes instead.",
        )

    def test_upload_and_inspect_project_via_api(self) -> None:
        """Simulate real browser interaction: upload zip, query analysis, query file."""
        code = (
            "import sys\n"
            "def test_fn(items=[]):\n"
            "    try:\n"
            "        val = 100\n"
            "    except:\n"
            "        pass\n"
            "    return items\n"
        )
        zip_bytes = _create_zip({"src/app.py": code})

        # 1. POST /api/upload
        req = urllib.request.Request(
            f"{self.base_url}/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 201)
            upload_res = json.loads(resp.read().decode("utf-8"))
            session_id = upload_res["session_id"]
            csrf_token = upload_res["csrf_token"]
            self.assertIn("src/app.py", upload_res["extracted_files"])
            self.assertGreater(len(upload_res["analysis"]["findings"]), 0)

        # 2. GET /api/project/<id>/file?path=src/app.py
        file_req = urllib.request.Request(f"{self.base_url}/api/project/{session_id}/file?path=src/app.py")
        with urllib.request.urlopen(file_req) as file_resp:
            self.assertEqual(file_resp.status, 200)
            file_res = json.loads(file_resp.read().decode("utf-8"))
            self.assertEqual(file_res["content"], code)

        # 3. GET /api/pedagogy/mutable-default?level=beginner
        ped_req = urllib.request.Request(f"{self.base_url}/api/pedagogy/mutable-default?level=beginner")
        with urllib.request.urlopen(ped_req) as ped_resp:
            self.assertEqual(ped_resp.status, 200)
            ped_res = json.loads(ped_resp.read().decode("utf-8"))
            self.assertIn("what_it_means", ped_res["explanation"])

        # 4. GET /api/pedagogy/glossary
        glos_req = urllib.request.Request(f"{self.base_url}/api/pedagogy/glossary")
        with urllib.request.urlopen(glos_req) as glos_resp:
            self.assertEqual(glos_resp.status, 200)
            glos_res = json.loads(glos_resp.read().decode("utf-8"))
            self.assertIn("mutable", glos_res["glossary"])

        # 5. Clean up session via DELETE
        del_req = urllib.request.Request(
            f"{self.base_url}/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
            method="DELETE",
        )
        with urllib.request.urlopen(del_req) as del_resp:
            self.assertEqual(del_resp.status, 200)

    def test_malicious_code_and_html_tokens_cannot_break_json_or_execute(self) -> None:
        """Verify that files with HTML tags in source code are properly contained and cannot inject script."""
        malicious_content = (
            "# <script>alert('XSS')</script>\n"
            "html_string = '<img src=x onerror=alert(1)>'\n"
            "def broken(x=[]):\n"
            "    pass\n"
        )
        zip_bytes = _create_zip({"xss_test.py": malicious_content})

        req = urllib.request.Request(
            f"{self.base_url}/api/upload",
            data=zip_bytes,
            headers={"Content-Type": "application/zip"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 201)
            data = json.loads(resp.read().decode("utf-8"))
            session_id = data["session_id"]
            csrf_token = data["csrf_token"]

        # Fetch file
        file_req = urllib.request.Request(f"{self.base_url}/api/project/{session_id}/file?path=xss_test.py")
        with urllib.request.urlopen(file_req) as file_resp:
            self.assertEqual(file_resp.status, 200)
            file_res = json.loads(file_resp.read().decode("utf-8"))
            self.assertEqual(file_res["content"], malicious_content)

        # Cleanup
        del_req = urllib.request.Request(
            f"{self.base_url}/api/project/{session_id}",
            data=json.dumps({"csrf_token": csrf_token}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_token},
            method="DELETE",
        )
        urllib.request.urlopen(del_req)


if __name__ == "__main__":
    unittest.main()
