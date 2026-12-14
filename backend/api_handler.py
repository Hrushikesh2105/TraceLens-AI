"""TraceLens AI - REST API Handler (Stage 6).

Implements REST API endpoints connecting all core TraceLens engines:
- Zip project upload & safe extraction (archive_extractor.py)
- Pre-flight secret scanning & redaction (secret_scanner.py)
- Multi-file AST analysis & dependency exploration (project_analyzer.py)
- Student learning mode pedagogy explanations (pedagogy_engine.py)
- Smart fix proposals, unified diffs, atomic apply & rollback (fix_preview.py)
- Secure fix verification sandbox (sandbox_runner.py)
- Session isolation & path traversal protections (session_manager.py)

Enforces defense-in-depth security:
- Strict path traversal protection on file viewing.
- CSRF token validation on all state-changing endpoints.
- Per-session concurrency locks during fix apply/rollback/verify.
- Bounded upload size (10 MB) and extraction quotas.
- Container requirement for test execution (host execution strictly refused).
- Consistent JSON error envelopes without leaking sensitive server traces.
"""

from __future__ import annotations

from dataclasses import asdict
import email
import email.policy
import io
import json
import logging
from pathlib import Path
import re
from typing import Any
import urllib.parse
import zipfile

from backend.archive_extractor import (
    ArchiveExtractionError,
    ArchiveLimits,
    ArchiveSecurityError,
    extract_archive,
)
from backend.fix_preview import (
    FixProposal,
    _hash_content,
    apply_fix,
    generate_project_fix_proposals,
    rollback_fix,
)
from backend.pedagogy_engine import (
    LearningLevel,
    explain_finding,
    get_glossary,
)
from backend.project_analyzer import analyze_project
from backend.sandbox_runner import (
    ExecutionBackend,
    IsolatedContainerBackend,
    verify_fix,
)
from backend.secret_scanner import redact_secrets, scan_project_secrets
from backend.session_manager import (
    ProjectSession,
    SessionManager,
    default_session_manager,
)

logger = logging.getLogger("tracelens.api")


class APIHandler:
    """Dispatches and executes REST API requests for TraceLens AI."""

    def __init__(
        self,
        session_manager: SessionManager | None = None,
        execution_backend: ExecutionBackend | None = None,
    ) -> None:
        self.session_manager = session_manager or default_session_manager
        self.execution_backend = execution_backend or IsolatedContainerBackend()
        self.max_upload_size = ArchiveLimits().max_archive_size_bytes

    # -------------------------------------------------------------------------
    # Response formatting helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _json_response(
        status_code: int,
        data: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Generate a structured JSON response tuple (status, headers, body)."""
        body_bytes = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body_bytes)),
            "Cache-Control": "no-store, no-cache, must-revalidate",
        }
        if extra_headers:
            headers.update(extra_headers)
        return status_code, headers, body_bytes

    def _error_response(
        self,
        status_code: int,
        message: str,
        extra_fields: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Generate a standardized error JSON response."""
        data: dict[str, Any] = {"success": False, "error": message}
        if extra_fields:
            data.update(extra_fields)
        return self._json_response(status_code, data)

    @staticmethod
    def _parse_json_body(body_bytes: bytes) -> dict[str, Any] | None:
        """Safely parse JSON request body."""
        if not body_bytes:
            return None
        try:
            parsed = json.loads(body_bytes.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _check_csrf(
        self,
        session: ProjectSession,
        headers: dict[str, str],
        body_data: dict[str, Any] | None,
    ) -> bool:
        """Validate CSRF token from request headers or JSON payload."""
        token: str | None = None
        for k, v in headers.items():
            if k.lower() == "x-csrf-token":
                token = v
                break
        if not token and body_data:
            token = body_data.get("csrf_token")
        return self.session_manager.validate_csrf(session, token)

    @staticmethod
    def _parse_optional_int(val: Any) -> tuple[int | None, bool]:
        """Parse an optional integer field; returns (value_or_none, is_valid)."""
        if val is None or val == "":
            return None, True
        if isinstance(val, bool):
            return None, False
        try:
            return int(val), True
        except (ValueError, TypeError):
            return None, False

    @staticmethod
    def _proposal_matches_identity(
        proposal: FixProposal,
        *,
        file_path: str | None = None,
        rule_id: str | None = None,
        line_number: int | None = None,
        original_hash: str | None = None,
    ) -> bool:
        """Check whether a FixProposal matches all non-None identity attributes."""
        if file_path is not None:
            if proposal.file_path.replace("\\", "/") != file_path.replace("\\", "/"):
                return False
        if rule_id is not None and proposal.rule_id != rule_id:
            return False
        if line_number is not None and proposal.line_number != line_number:
            return False
        if original_hash is not None and proposal.original_hash != original_hash:
            return False
        return True

    def _resolve_cached_proposal(
        self, session: ProjectSession, body_data: dict[str, Any]
    ) -> tuple[FixProposal | None, int | None, tuple[int, dict[str, str], bytes] | None]:
        """Resolve an active FixProposal from session cache with identity verification."""
        proposals_cache = session.proposals_cache or []
        fp_raw = body_data.get("file_path")
        fp = str(fp_raw).replace("\\", "/") if fp_raw is not None else None
        rid = body_data.get("rule_id")
        ln, ln_valid = self._parse_optional_int(body_data.get("line_number"))
        if not ln_valid:
            return None, None, self._error_response(400, "Invalid line_number format.")
        orig_hash = body_data.get("original_hash")

        if "proposal_index" in body_data and body_data["proposal_index"] is not None:
            try:
                idx = int(body_data["proposal_index"])
            except (ValueError, TypeError):
                return None, None, self._error_response(400, "Invalid proposal_index format.")
            if 0 <= idx < len(proposals_cache):
                candidate = proposals_cache[idx]
                if (
                    fp is not None
                    or rid is not None
                    or ln is not None
                    or orig_hash is not None
                ) and not self._proposal_matches_identity(
                    candidate,
                    file_path=fp,
                    rule_id=rid,
                    line_number=ln,
                    original_hash=orig_hash,
                ):
                    return (
                        None,
                        None,
                        self._error_response(
                            409,
                            "Selected fix proposal is stale or does not match the target finding.",
                        ),
                    )
                return candidate, idx, None
            return None, None, self._error_response(404, "Matching fix proposal not found.")

        if fp is not None and rid is not None:
            for idx, candidate in enumerate(proposals_cache):
                if self._proposal_matches_identity(
                    candidate,
                    file_path=fp,
                    rule_id=rid,
                    line_number=ln,
                    original_hash=orig_hash,
                ):
                    return candidate, idx, None

        return None, None, self._error_response(404, "Matching fix proposal not found.")

    @staticmethod
    def _sanitize_analysis_for_response(analysis: dict[str, Any] | None) -> dict[str, Any] | None:
        """Redact any credentials inside AST finding snippets before API serialization."""
        if not isinstance(analysis, dict):
            return analysis
        sanitized = dict(analysis)
        raw_findings = analysis.get("findings")
        if isinstance(raw_findings, list):
            safe_findings: list[dict[str, Any]] = []
            for item in raw_findings:
                if isinstance(item, dict):
                    copy_item = dict(item)
                    fname = copy_item.get("file_name")
                    for field_name in ("code_evidence", "explanation"):
                        val = copy_item.get(field_name)
                        if isinstance(val, str) and val:
                            copy_item[field_name], _ = redact_secrets(val, file_name=fname)
                    safe_findings.append(copy_item)
                else:
                    safe_findings.append(item)
            sanitized["findings"] = safe_findings
        return sanitized

    def _serialize_applied_fixes(self, session: ProjectSession) -> list[dict[str, Any]]:
        """Serialize currently active applied fixes whose verified backup exists on disk."""
        applied_list: list[dict[str, Any]] = []
        for prop in session.applied_proposals:
            if not isinstance(prop, FixProposal):
                continue
            resolved = self.session_manager.safe_resolve_path(session, prop.file_path)
            if not resolved:
                continue
            backup_path = resolved.with_suffix(resolved.suffix + ".bak")
            if not backup_path.exists() or not backup_path.is_file():
                continue
            safe_reason = ""
            if prop.reason:
                safe_reason, _ = redact_secrets(prop.reason, file_name=prop.file_path)
            applied_list.append(
                {
                    "file_path": prop.file_path.replace("\\", "/"),
                    "rule_id": prop.rule_id,
                    "line_number": prop.line_number,
                    "original_hash": prop.original_hash,
                    "reason": safe_reason,
                }
            )
        return applied_list

    def _record_applied_proposal(
        self, session: ProjectSession, proposal: FixProposal, source_index: int | None
    ) -> None:
        """Record an applied proposal as the active rollback target for its file."""
        norm_fp = proposal.file_path.replace("\\", "/")
        session.applied_proposals = [
            p
            for p in session.applied_proposals
            if not (hasattr(p, "file_path") and p.file_path.replace("\\", "/") == norm_fp)
        ]
        session.applied_proposals.append(proposal)
        applied_map = getattr(session, "_applied_source_indices", None)
        if not isinstance(applied_map, dict):
            applied_map = {}
            setattr(session, "_applied_source_indices", applied_map)
        applied_map[id(proposal)] = source_index

    # -------------------------------------------------------------------------
    # ZIP Payload parsing
    # -------------------------------------------------------------------------

    def _extract_zip_bytes(
        self, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[bytes | None, str | None]:
        """Extract ZIP binary content from either multipart/form-data or raw stream."""
        if not body_bytes:
            return None, "Empty request body."

        content_type = ""
        for k, v in headers.items():
            if k.lower() == "content-type":
                content_type = v
                break

        lower_ct = content_type.lower()
        if "multipart/form-data" in lower_ct:
            try:
                mime_msg = email.message_from_bytes(
                    b"Content-Type: " + content_type.encode("utf-8") + b"\r\n\r\n" + body_bytes,
                    policy=email.policy.default,
                )
                # First pass: find a part named or with filename ending in .zip
                for part in mime_msg.iter_parts():
                    filename = part.get_filename() or ""
                    disp = part.get("Content-Disposition", "")
                    if (
                        filename.lower().endswith(".zip")
                        or 'name="file"' in disp
                        or 'name="archive"' in disp
                        or 'name="project"' in disp
                    ):
                        data = part.get_payload(decode=True)
                        if data:
                            return data, None

                # Second pass: accept first part that has payload data
                for part in mime_msg.iter_parts():
                    data = part.get_payload(decode=True)
                    if data:
                        return data, None

                return None, "No file attachment found in multipart form-data upload."
            except Exception as exc:
                return None, f"Failed parsing multipart request: {exc}"

        # Raw binary upload or octet-stream
        if body_bytes.startswith(b"PK\x03\x04") or "zip" in lower_ct or "octet-stream" in lower_ct:
            return body_bytes, None

        return None, "Unsupported Content-Type or invalid archive payload. Expected application/zip or multipart/form-data."

    # -------------------------------------------------------------------------
    # Request Dispatcher
    # -------------------------------------------------------------------------

    def dispatch(
        self,
        method: str,
        full_path: str,
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        """Dispatch an incoming HTTP request to the matching API route."""
        try:
            parsed_url = urllib.parse.urlparse(full_path)
            path = parsed_url.path
            query = urllib.parse.parse_qs(parsed_url.query)
            method = method.upper()

            parts = [p for p in path.strip("/").split("/") if p]

            # Route: GET /api/system/status
            if parts == ["api", "system", "status"]:
                if method != "GET":
                    return self._error_response(405, f"Method {method} not allowed for /api/system/status")
                return self.handle_system_status()

            # Route: POST /api/upload
            if parts == ["api", "upload"]:
                if method != "POST":
                    return self._error_response(405, f"Method {method} not allowed for /api/upload")
                return self.handle_upload(headers, body_bytes)

            # Route: GET /api/pedagogy/glossary
            if parts == ["api", "pedagogy", "glossary"]:
                if method != "GET":
                    return self._error_response(405, f"Method {method} not allowed for /api/pedagogy/glossary")
                return self.handle_pedagogy_glossary()

            # Route: GET /api/pedagogy/<rule_id>
            if len(parts) == 3 and parts[:2] == ["api", "pedagogy"]:
                if method != "GET":
                    return self._error_response(405, f"Method {method} not allowed for /api/pedagogy/<rule_id>")
                return self.handle_pedagogy(parts[2], query)

            # Project session routes: /api/project/<session_id>/...
            if len(parts) >= 3 and parts[:2] == ["api", "project"]:
                session_id = parts[2]

                # DELETE /api/project/<session_id>
                if len(parts) == 3:
                    if method == "DELETE":
                        return self.handle_delete_session(session_id, headers, body_bytes)
                    return self._error_response(405, f"Method {method} not allowed for /api/project/<id>")

                # Sub-routes
                sub_action = parts[3]

                # GET /api/project/<session_id>/analysis
                if sub_action == "analysis" and len(parts) == 4:
                    if method != "GET":
                        return self._error_response(405, f"Method {method} not allowed for analysis endpoint")
                    return self.handle_get_analysis(session_id, query)

                # GET /api/project/<session_id>/file
                if sub_action == "file" and len(parts) == 4:
                    if method != "GET":
                        return self._error_response(405, f"Method {method} not allowed for file endpoint")
                    return self.handle_get_file(session_id, query)

                # GET /api/project/<session_id>/fixes
                if sub_action == "fixes" and len(parts) == 4:
                    if method != "GET":
                        return self._error_response(405, f"Method {method} not allowed for fixes endpoint")
                    return self.handle_get_fixes(session_id)

                # Fix action endpoints: /api/project/<session_id>/fix/<action>
                if sub_action == "fix" and len(parts) == 5:
                    fix_op = parts[4]
                    if fix_op == "apply":
                        if method != "POST":
                            return self._error_response(405, "Method not allowed for fix/apply")
                        return self.handle_apply_fix(session_id, headers, body_bytes)

                    if fix_op == "rollback":
                        if method != "POST":
                            return self._error_response(405, "Method not allowed for fix/rollback")
                        return self.handle_rollback_fix(session_id, headers, body_bytes)

                    if fix_op == "verify":
                        if method != "POST":
                            return self._error_response(405, "Method not allowed for fix/verify")
                        return self.handle_verify_fix(session_id, headers, body_bytes)

            return self._error_response(404, f"API endpoint not found: {path}")

        except Exception as exc:
            logger.error("Unhandled exception in APIHandler dispatch: %s", exc, exc_info=True)
            return self._error_response(500, "Internal server error occurred.")

    # -------------------------------------------------------------------------
    # Route Handlers
    # -------------------------------------------------------------------------

    def handle_system_status(self) -> tuple[int, dict[str, str], bytes]:
        """Return server health and container isolation readiness."""
        container_avail = self.execution_backend.is_available()
        runtime_bin = getattr(self.execution_backend, "runtime_bin", None)
        return self._json_response(
            200,
            {
                "success": True,
                "status": "online",
                "active_sessions": self.session_manager.get_active_session_count(),
                "container_isolation_available": container_avail,
                "container_runtime": runtime_bin,
            },
        )

    def handle_upload(
        self, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        """Validate, extract, scan, and analyze an uploaded Python project archive."""
        if len(body_bytes) > self.max_upload_size:
            return self._error_response(
                413,
                f"Upload exceeds maximum permitted size of {self.max_upload_size} bytes (10 MB).",
            )

        zip_bytes, extract_err = self._extract_zip_bytes(headers, body_bytes)
        if extract_err or not zip_bytes:
            return self._error_response(400, extract_err or "No ZIP data provided in upload.")

        if not zipfile.is_zipfile(io.BytesIO(zip_bytes)):
            return self._error_response(400, "Uploaded payload is not a valid ZIP archive.")

        session = self.session_manager.create_session()
        try:
            extraction_result = extract_archive(
                zip_bytes,
                destination_dir=session.project_dir,
                limits=ArchiveLimits(),
            )
            if not extraction_result.get("success"):
                self.session_manager.delete_session(session.session_id)
                err_msg = extraction_result.get("error") or "Failed to extract project archive."
                return self._error_response(400, f"Extraction failed: {err_msg}")

            # Run pre-flight secret scan
            secrets_report = scan_project_secrets(session.project_dir)

            # Run multi-file AST static code analysis
            analysis_report = analyze_project(session.project_dir)

            # Generate fix proposals
            proposals = generate_project_fix_proposals(session.project_dir, analysis_report)

            # Cache results in session
            session.secrets_cache = secrets_report
            session.analysis_cache = analysis_report
            session.proposals_cache = proposals

            response_data = {
                "success": True,
                "session_id": session.session_id,
                "csrf_token": session.csrf_token,
                "extracted_files": extraction_result.get("extracted_files", []),
                "total_files": extraction_result.get("total_files", 0),
                "total_bytes": extraction_result.get("total_bytes", 0),
                "secrets": secrets_report,
                "analysis": self._sanitize_analysis_for_response(analysis_report),
                "proposals": [p.to_dict() for p in proposals],
                "applied_fixes": self._serialize_applied_fixes(session),
            }
            return self._json_response(201, response_data)

        except ArchiveSecurityError as sec_err:
            self.session_manager.delete_session(session.session_id)
            return self._error_response(400, f"Security violation during extraction: {sec_err}")
        except ArchiveExtractionError as ext_err:
            self.session_manager.delete_session(session.session_id)
            return self._error_response(400, f"Archive extraction error: {ext_err}")
        except Exception as exc:
            self.session_manager.delete_session(session.session_id)
            logger.error("Unexpected error during upload processing: %s", exc, exc_info=True)
            return self._error_response(500, "Internal server error during project extraction and analysis.")

    def handle_get_analysis(
        self, session_id: str, query: dict[str, list[str]]
    ) -> tuple[int, dict[str, str], bytes]:
        """Retrieve or refresh cached AST analysis and secret findings for a project session."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        refresh = query.get("refresh", ["false"])[0].lower() in ("true", "1", "yes")

        with session.lock:
            if refresh or session.analysis_cache is None or session.secrets_cache is None:
                session.secrets_cache = scan_project_secrets(session.project_dir)
                session.analysis_cache = analyze_project(session.project_dir)
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, session.analysis_cache
                )

            proposals_list = [p.to_dict() for p in (session.proposals_cache or [])]
            return self._json_response(
                200,
                {
                    "success": True,
                    "session_id": session.session_id,
                    "secrets": session.secrets_cache,
                    "analysis": self._sanitize_analysis_for_response(session.analysis_cache),
                    "proposals": proposals_list,
                    "applied_fixes": self._serialize_applied_fixes(session),
                },
            )

    def handle_get_file(
        self, session_id: str, query: dict[str, list[str]]
    ) -> tuple[int, dict[str, str], bytes]:
        """Safely fetch file contents from the session workspace with path traversal protection."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        rel_paths = query.get("path", [])
        if not rel_paths or not rel_paths[0].strip():
            return self._error_response(400, "Query parameter 'path' is required.")

        rel_path = rel_paths[0].strip()
        resolved_file = self.session_manager.safe_resolve_path(session, rel_path)

        if resolved_file is None:
            return self._error_response(
                403,
                f"Access denied: path escapes session directory: '{rel_path}'",
            )

        if not resolved_file.exists() or not resolved_file.is_file():
            return self._error_response(404, f"File not found: '{rel_path}'")

        try:
            with open(resolved_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

            sanitized_content, secret_hits = redact_secrets(content, file_name=rel_path)
            return self._json_response(
                200,
                {
                    "success": True,
                    "session_id": session.session_id,
                    "file_path": rel_path.replace("\\", "/"),
                    "content": sanitized_content,
                    "secrets_redacted": len(secret_hits) > 0,
                },
            )
        except Exception as exc:
            logger.error("Failed reading session file %s: %s", rel_path, exc, exc_info=True)
            return self._error_response(500, "Failed to read requested file.")

    def handle_get_fixes(self, session_id: str) -> tuple[int, dict[str, str], bytes]:
        """Retrieve generated fix proposals for the session."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        with session.lock:
            if session.proposals_cache is None:
                analysis = session.analysis_cache or analyze_project(session.project_dir)
                session.analysis_cache = analysis
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, analysis
                )

            proposals_list = [p.to_dict() for p in session.proposals_cache]
            return self._json_response(
                200,
                {
                    "success": True,
                    "session_id": session.session_id,
                    "proposals": proposals_list,
                    "applied_fixes": self._serialize_applied_fixes(session),
                },
            )

    def handle_apply_fix(
        self, session_id: str, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        """Apply an approved fix proposal to the project source code."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        body_data = self._parse_json_body(body_bytes)
        if not body_data:
            return self._error_response(400, "Invalid JSON body.")

        if not self._check_csrf(session, headers, body_data):
            return self._error_response(403, "Invalid or missing CSRF token.")

        confirm = body_data.get("confirm", False)
        if not confirm:
            return self._error_response(
                400,
                "Explicit user confirmation is required (confirm=True).",
            )

        with session.lock:
            if session.proposals_cache is None:
                analysis = session.analysis_cache or analyze_project(session.project_dir)
                session.analysis_cache = analysis
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, analysis
                )

            proposal, resolved_idx, resolve_err = self._resolve_cached_proposal(session, body_data)
            if resolve_err is not None:
                return resolve_err
            assert proposal is not None

            if not proposal.can_auto_fix:
                return self._error_response(
                    400,
                    "Cannot automatically apply fix: manual review is required for this finding.",
                    extra_fields={"manual_review_note": proposal.manual_review_note},
                )

            result = apply_fix(proposal, session.project_dir, confirm=True, create_backup=True)
            if result.get("success"):
                self._record_applied_proposal(session, proposal, resolved_idx)
                # Refresh analysis and proposals cache
                session.analysis_cache = analyze_project(session.project_dir)
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, session.analysis_cache
                )
                return self._json_response(
                    200,
                    {
                        "success": True,
                        "result": result,
                        "analysis": self._sanitize_analysis_for_response(session.analysis_cache),
                        "proposals": [p.to_dict() for p in session.proposals_cache],
                        "applied_fixes": self._serialize_applied_fixes(session),
                    },
                )
            else:
                return self._error_response(
                    400,
                    result.get("error", "Failed to apply fix proposal."),
                )

    def handle_rollback_fix(
        self, session_id: str, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        """Rollback an applied fix using the verified backup associated with that proposal."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        body_data = self._parse_json_body(body_bytes)
        if not body_data:
            return self._error_response(400, "Invalid JSON body.")

        if not self._check_csrf(session, headers, body_data):
            return self._error_response(403, "Invalid or missing CSRF token.")

        with session.lock:
            if session.proposals_cache is None:
                analysis = session.analysis_cache or analyze_project(session.project_dir)
                session.analysis_cache = analysis
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, analysis
                )

            fp_raw = body_data.get("file_path")
            fp = str(fp_raw).replace("\\", "/") if fp_raw is not None else None
            rid = body_data.get("rule_id")
            ln, ln_valid = self._parse_optional_int(body_data.get("line_number"))
            if not ln_valid:
                return self._error_response(400, "Invalid line_number format.")
            orig_hash = body_data.get("original_hash")

            proposal: FixProposal | None = None
            if fp is not None:
                for p in reversed(session.applied_proposals):
                    if isinstance(p, FixProposal) and self._proposal_matches_identity(
                        p,
                        file_path=fp,
                        rule_id=rid,
                        line_number=ln,
                        original_hash=orig_hash,
                    ):
                        proposal = p
                        break

                if not proposal:
                    other_for_file = next(
                        (
                            p
                            for p in reversed(session.applied_proposals)
                            if isinstance(p, FixProposal)
                            and p.file_path.replace("\\", "/") == fp
                        ),
                        None,
                    )
                    if other_for_file is not None:
                        return self._error_response(
                            409,
                            f"Rollback rejected: the active backup for '{fp}' belongs to a different applied fix ({other_for_file.rule_id}).",
                        )
                    return self._error_response(
                        404, "No applied fix matching the selected proposal was found to roll back."
                    )
            elif "proposal_index" in body_data:
                try:
                    idx = int(body_data["proposal_index"])
                except (ValueError, TypeError):
                    return self._error_response(400, "Invalid proposal_index format.")

                if idx < 0:
                    return self._error_response(404, "Matching applied fix proposal not found.")

                applied_map = getattr(session, "_applied_source_indices", {})
                matches_by_source = [
                    p
                    for p in reversed(session.applied_proposals)
                    if isinstance(p, FixProposal) and applied_map.get(id(p)) == idx
                ]
                if len(matches_by_source) == 1:
                    proposal = matches_by_source[0]
                elif len(matches_by_source) > 1:
                    return self._error_response(
                        409,
                        "Ambiguous proposal_index for rollback; specify file_path and rule_id.",
                    )
                elif (
                    len(session.applied_proposals) == 1
                    and idx == 0
                    and isinstance(session.applied_proposals[0], FixProposal)
                    and applied_map.get(id(session.applied_proposals[0])) is None
                ):
                    proposal = session.applied_proposals[0]

            if not proposal:
                return self._error_response(404, "Matching applied fix proposal not found.")

            resolved_target = self.session_manager.safe_resolve_path(session, proposal.file_path)
            if not resolved_target:
                return self._error_response(403, "Access denied for rollback target.")
            backup_path = resolved_target.with_suffix(resolved_target.suffix + ".bak")
            if not backup_path.exists() or not backup_path.is_file():
                return self._error_response(400, f"Backup file not found: {backup_path.name}")
            if proposal.original_hash:
                try:
                    backup_content = backup_path.read_text(encoding="utf-8")
                    if _hash_content(backup_content) != proposal.original_hash:
                        return self._error_response(
                            409,
                            "Backup file hash does not match the selected applied fix proposal.",
                        )
                except OSError as exc:
                    return self._error_response(500, f"Failed reading backup file: {exc}")

            result = rollback_fix(proposal, session.project_dir)
            if result.get("success"):
                if proposal in session.applied_proposals:
                    session.applied_proposals.remove(proposal)
                applied_map = getattr(session, "_applied_source_indices", None)
                if isinstance(applied_map, dict):
                    applied_map.pop(id(proposal), None)
                session.analysis_cache = analyze_project(session.project_dir)
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, session.analysis_cache
                )
                return self._json_response(
                    200,
                    {
                        "success": True,
                        "result": result,
                        "analysis": self._sanitize_analysis_for_response(session.analysis_cache),
                        "proposals": [p.to_dict() for p in session.proposals_cache],
                        "applied_fixes": self._serialize_applied_fixes(session),
                    },
                )
            else:
                return self._error_response(
                    400,
                    result.get("error", "Failed to rollback fix."),
                )

    def handle_verify_fix(
        self, session_id: str, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        """Verify fix in an isolated container sandbox. Refuses unisolated host execution."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        body_data = self._parse_json_body(body_bytes)
        if not body_data:
            return self._error_response(400, "Invalid JSON body.")

        if not self._check_csrf(session, headers, body_data):
            return self._error_response(403, "Invalid or missing CSRF token.")

        # Defense-in-depth: web server strictly requires container isolation
        if not self.execution_backend.is_available():
            return self._error_response(
                400,
                "Sandbox verification requires Docker or Podman for container isolation. "
                "Host execution is strictly disabled on the web server.",
                extra_fields={"status": "refused_insecure_environment"},
            )

        with session.lock:
            if session.proposals_cache is None:
                analysis = session.analysis_cache or analyze_project(session.project_dir)
                session.analysis_cache = analysis
                session.proposals_cache = generate_project_fix_proposals(
                    session.project_dir, analysis
                )

            proposal, _, resolve_err = self._resolve_cached_proposal(session, body_data)
            if resolve_err is not None:
                return resolve_err
            assert proposal is not None

            timeout_seconds = float(body_data.get("timeout_seconds", 10.0))
            timeout_seconds = max(1.0, min(timeout_seconds, 60.0))

            report = verify_fix(
                proposal=proposal,
                project_root=session.project_dir,
                user_approved=True,
                allow_unisolated_host_execution=False,
                backend=self.execution_backend,
                timeout_seconds=timeout_seconds,
                revert_after_verification=True,
            )

            return self._json_response(200, {"success": True, "report": report.to_dict()})

    def handle_pedagogy(
        self, rule_id: str, query: dict[str, list[str]]
    ) -> tuple[int, dict[str, str], bytes]:
        """Return pedagogical explanation for a specific rule at requested learning level."""
        level_str = query.get("level", ["beginner"])[0].lower()
        if level_str not in ("beginner", "intermediate", "advanced"):
            level_str = "beginner"

        explanation = explain_finding(rule_id, level=level_str)
        return self._json_response(200, {"success": True, "explanation": explanation.to_dict()})

    def handle_pedagogy_glossary(self) -> tuple[int, dict[str, str], bytes]:
        """Return glossary of core Python terms."""
        glossary = get_glossary()
        return self._json_response(200, {"success": True, "glossary": glossary})

    def handle_delete_session(
        self, session_id: str, headers: dict[str, str], body_bytes: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        """Delete an active session and purge its project files."""
        session = self.session_manager.get_session(session_id)
        if not session:
            return self._error_response(404, "Session not found or expired.")

        body_data = self._parse_json_body(body_bytes)
        if not self._check_csrf(session, headers, body_data):
            return self._error_response(403, "Invalid or missing CSRF token.")

        deleted = self.session_manager.delete_session(session_id)
        if deleted:
            return self._json_response(200, {"success": True, "message": "Session deleted."})
        return self._error_response(500, "Failed to delete session.")
