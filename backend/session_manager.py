"""TraceLens AI - Web Session Manager (Stage 6).

Manages isolated user sessions for uploaded Python projects.
Enforces strict security constraints:
- Cryptographically unpredictable session identifiers (secrets.token_hex).
- Strong CSRF tokens per session.
- Per-session filesystem isolation under a dedicated uploads directory.
- Strict path traversal protection (preventing cross-session or host filesystem escaping).
- Thread-safe synchronization locks per session to prevent conflicting concurrent fix operations.
- Deterministic session expiration and cleanup of temporary directories.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import secrets
import shutil
import threading
import time
from typing import Any

from backend.fix_preview import _safe_resolve_path


@dataclass
class ProjectSession:
    """Represents an active student project analysis session."""

    session_id: str
    csrf_token: str
    project_dir: Path
    created_at: float = field(default_factory=time.time)
    last_active: float = field(default_factory=time.time)
    lock: threading.Lock = field(default_factory=threading.Lock)
    analysis_cache: dict[str, Any] | None = None
    secrets_cache: dict[str, Any] | None = None
    proposals_cache: list[Any] | None = None
    applied_proposals: list[Any] = field(default_factory=list)

    def touch(self) -> None:
        """Update last active timestamp."""
        self.last_active = time.time()

    def to_dict(self) -> dict[str, Any]:
        """Convert session metadata to JSON-compatible dictionary (excluding internal locks)."""
        return {
            "session_id": self.session_id,
            "created_at": self.created_at,
            "last_active": self.last_active,
            "project_dir": str(self.project_dir),
            "has_analysis": self.analysis_cache is not None,
            "has_secrets": self.secrets_cache is not None,
            "has_proposals": self.proposals_cache is not None,
        }


class SessionManager:
    """Thread-safe manager for student project analysis sessions."""

    def __init__(self, base_upload_dir: str | Path | None = None) -> None:
        if base_upload_dir is not None:
            self.base_dir = Path(base_upload_dir).resolve()
        else:
            # Default to a dedicated workspace_uploads directory in project root
            self.base_dir = Path(__file__).resolve().parent.parent / "workspace_uploads"

        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._sessions: dict[str, ProjectSession] = {}
        self._manager_lock = threading.Lock()

    def create_session(self) -> ProjectSession:
        """Create a new isolated project session with cryptographically secure tokens."""
        session_id = secrets.token_hex(16)
        csrf_token = secrets.token_hex(24)

        session_dir = self.base_dir / session_id
        session_dir.mkdir(parents=True, exist_ok=True)

        session = ProjectSession(
            session_id=session_id,
            csrf_token=csrf_token,
            project_dir=session_dir,
        )

        with self._manager_lock:
            self._sessions[session_id] = session

        return session

    def get_session(self, session_id: str | None) -> ProjectSession | None:
        """Retrieve a session by ID and update its active timestamp."""
        if not session_id or not isinstance(session_id, str):
            return None

        # Verify hex format to reject path traversal attempts in session_id
        if not all(c in "0123456789abcdefABCDEF" for c in session_id) or len(session_id) != 32:
            return None

        with self._manager_lock:
            session = self._sessions.get(session_id)
            if session:
                session.touch()
            return session

    def validate_csrf(self, session: ProjectSession, token: str | None) -> bool:
        """Validate CSRF token using constant-time comparison."""
        if not token or not isinstance(token, str):
            return False
        return secrets.compare_digest(session.csrf_token, token)

    def safe_resolve_path(self, session: ProjectSession, relative_path: str) -> Path | None:
        """Resolve a relative path strictly within the session's project directory."""
        if not relative_path or not isinstance(relative_path, str):
            return None

        # Delegate to existing tested _safe_resolve_path from fix_preview
        full_path = _safe_resolve_path(session.project_dir, relative_path)
        if full_path is None:
            return None

        # Double check that the resolved path is indeed a descendant of session.project_dir
        try:
            full_path.relative_to(session.project_dir.resolve())
            return full_path
        except ValueError:
            return None

    def delete_session(self, session_id: str) -> bool:
        """Delete a session and safely remove its storage directory."""
        with self._manager_lock:
            session = self._sessions.pop(session_id, None)

        if session:
            try:
                shutil.rmtree(session.project_dir, ignore_errors=True)
            except Exception:
                pass
            return True
        return False

    def cleanup_expired_sessions(self, max_age_seconds: float = 3600.0) -> int:
        """Clean up sessions inactive for longer than max_age_seconds."""
        now = time.time()
        expired_ids: list[str] = []

        with self._manager_lock:
            for s_id, session in self._sessions.items():
                if (now - session.last_active) > max_age_seconds:
                    expired_ids.append(s_id)

        count = 0
        for s_id in expired_ids:
            if self.delete_session(s_id):
                count += 1
        return count

    def get_active_session_count(self) -> int:
        """Return the number of active sessions."""
        with self._manager_lock:
            return len(self._sessions)


# Global default session manager instance
default_session_manager = SessionManager()
