"""TraceLens AI - Backend Web Server (Stage 6).

Implements a local HTTP server using Python's standard library `http.server.ThreadingHTTPServer`.
Serves:
- REST API routes (/api/*) delegated to APIHandler.
- Static dashboard assets from frontend/ directory.
- Hardened security headers on every response.
- Strict localhost binding (127.0.0.1) by default.
- Bounded streaming request body limits (10 MB).
- Defense against path traversal in static file serving.
"""

from __future__ import annotations

import http.server
import json
import logging
import mimetypes
from pathlib import Path
import socketserver
from typing import Any
import urllib.parse

from backend.api_handler import APIHandler
from backend.archive_extractor import ArchiveLimits

logger = logging.getLogger("tracelens.server")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
MAX_REQUEST_BODY_BYTES = ArchiveLimits().max_archive_size_bytes  # 10 MB

_DEFAULT_INDEX_HTML = (
    b"<!DOCTYPE html>\n"
    b'<html lang="en">\n'
    b"<head>\n"
    b'    <meta charset="UTF-8">\n'
    b'    <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
    b"    <title>TraceLens AI Dashboard</title>\n"
    b"</head>\n"
    b"<body>\n"
    b"    <h1>TraceLens AI Server</h1>\n"
    b"    <p>TraceLens AI server is online. Frontend UI dashboard will be loaded here.</p>\n"
    b"</body>\n"
    b"</html>\n"
)


class TraceLensRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler providing API dispatching, static asset serving, and security headers."""

    server_version = "TraceLensServer/1.0"
    sys_version = ""

    # Typed access to custom attributes attached to TraceLensServer
    server: TraceLensServer

    def log_message(self, format: str, *args: Any) -> None:
        """Route standard HTTP access logs to python logging rather than stderr."""
        logger.debug(
            "%s - - [%s] %s",
            self.address_string(),
            self.log_date_time_string(),
            format % args,
        )

    def _send_response_tuple(
        self,
        status_code: int,
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> None:
        """Send complete HTTP response with mandatory defense-in-depth security headers."""
        self.send_response(status_code)

        # Standard defense-in-depth security headers
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';",
        )
        self.send_header("Referrer-Policy", "no-referrer")

        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body_bytes)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_request_body(
        self, max_bytes: int = MAX_REQUEST_BODY_BYTES
    ) -> tuple[bytes | None, str | None]:
        """Read request body safely enforcing bounded memory size."""
        content_length_str = self.headers.get("Content-Length")
        if content_length_str is not None:
            try:
                length = int(content_length_str)
            except ValueError:
                return None, "Invalid Content-Length header."
            if length > max_bytes:
                return None, f"Payload too large. Exceeds limit of {max_bytes} bytes (10 MB)."
            if length < 0:
                return None, "Invalid negative Content-Length header."
            body = self.rfile.read(length)
            return body, None
        else:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = self.rfile.read(min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, f"Payload too large. Exceeds limit of {max_bytes} bytes (10 MB)."
                chunks.append(chunk)
            return b"".join(chunks), None

    def _serve_static_file(
        self, file_path: Path, content_type: str | None = None
    ) -> None:
        """Serve a static asset with appropriate content-type and security headers."""
        if not file_path.exists() or not file_path.is_file():
            self._send_response_tuple(
                404,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"404 Not Found",
            )
            return

        if not content_type:
            guessed, _ = mimetypes.guess_type(str(file_path))
            content_type = guessed or "application/octet-stream"

        try:
            with open(file_path, "rb") as f:
                data = f.read()

            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(data)),
                "Cache-Control": "no-cache, must-revalidate",
            }
            self._send_response_tuple(200, headers, data)
        except Exception as exc:
            logger.error("Failed reading static asset %s: %s", file_path, exc)
            self._send_response_tuple(
                500,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"500 Internal Server Error",
            )

    def _handle_static(self) -> None:
        """Handle static frontend asset requests."""
        parsed = urllib.parse.urlparse(self.path)
        clean_path = parsed.path.lstrip("/")
        frontend_dir = self.server.frontend_dir

        if not clean_path or clean_path in ("index.html", "index.htm"):
            index_file = frontend_dir / "index.html"
            if index_file.is_file():
                self._serve_static_file(index_file, "text/html; charset=utf-8")
            else:
                self._send_response_tuple(
                    200,
                    {
                        "Content-Type": "text/html; charset=utf-8",
                        "Content-Length": str(len(_DEFAULT_INDEX_HTML)),
                    },
                    _DEFAULT_INDEX_HTML,
                )
            return

        target_path = (frontend_dir / clean_path).resolve()
        try:
            target_path.relative_to(frontend_dir.resolve())
        except ValueError:
            self._send_response_tuple(
                403,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"403 Forbidden: Path traversal prohibited.",
            )
            return

        self._serve_static_file(target_path)

    def do_OPTIONS(self) -> None:
        """Handle HTTP OPTIONS preflight request."""
        headers = {
            "Allow": "GET, POST, DELETE, OPTIONS",
            "Content-Length": "0",
        }
        self._send_response_tuple(204, headers, b"")

    def do_GET(self) -> None:
        """Handle HTTP GET requests."""
        if self.path.startswith("/api/"):
            status, headers, body = self.server.api_handler.dispatch(
                method="GET",
                full_path=self.path,
                headers=dict(self.headers),
                body_bytes=b"",
            )
            self._send_response_tuple(status, headers, body)
        else:
            self._handle_static()

    def do_POST(self) -> None:
        """Handle HTTP POST requests."""
        body_bytes, err = self._read_request_body()
        if err:
            status = 413 if "Payload too large" in err else 400
            self._send_response_tuple(
                status,
                {"Content-Type": "application/json; charset=utf-8"},
                json.dumps({"success": False, "error": err}).encode("utf-8"),
            )
            return

        status, headers, body = self.server.api_handler.dispatch(
            method="POST",
            full_path=self.path,
            headers=dict(self.headers),
            body_bytes=body_bytes or b"",
        )
        self._send_response_tuple(status, headers, body)

    def do_DELETE(self) -> None:
        """Handle HTTP DELETE requests."""
        body_bytes, err = self._read_request_body()
        if err:
            self._send_response_tuple(
                400,
                {"Content-Type": "application/json; charset=utf-8"},
                json.dumps({"success": False, "error": err}).encode("utf-8"),
            )
            return

        status, headers, body = self.server.api_handler.dispatch(
            method="DELETE",
            full_path=self.path,
            headers=dict(self.headers),
            body_bytes=body_bytes or b"",
        )
        self._send_response_tuple(status, headers, body)


class TraceLensServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded HTTP Server for TraceLens AI web application."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        api_handler: APIHandler | None = None,
        frontend_dir: Path | None = None,
    ) -> None:
        super().__init__(server_address, RequestHandlerClass)
        self.api_handler = api_handler or APIHandler()
        self.frontend_dir = (
            frontend_dir.resolve()
            if frontend_dir
            else Path(__file__).resolve().parent.parent / "frontend"
        )


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    api_handler: APIHandler | None = None,
    frontend_dir: Path | None = None,
) -> TraceLensServer:
    """Create and return a configured TraceLens HTTP server bound strictly to localhost."""
    if host in ("0.0.0.0", "::"):
        raise ValueError(
            f"Binding to public host '{host}' is strictly forbidden. "
            f"TraceLens server must bind to localhost ({DEFAULT_HOST})."
        )

    return TraceLensServer(
        (host, port),
        TraceLensRequestHandler,
        api_handler=api_handler,
        frontend_dir=frontend_dir,
    )


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    api_handler: APIHandler | None = None,
    frontend_dir: Path | None = None,
) -> None:
    """Start and run the TraceLens web server indefinitely."""
    server = create_server(
        host=host, port=port, api_handler=api_handler, frontend_dir=frontend_dir
    )
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    logger.info("TraceLens AI Server running at http://%s:%d", host, port)
    logger.info("Serving frontend from: %s", server.frontend_dir)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down TraceLens server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
