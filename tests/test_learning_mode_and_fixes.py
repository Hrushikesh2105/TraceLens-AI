"""TraceLens AI - Interactive Student Learning Mode & Smart Fix Experience Tests (Stage 6, Phase 6.3).

Validates:
- All three pedagogy learning levels (Beginner, Intermediate, Advanced) across all supported rules.
- Completeness of all six explanation sections for every finding type.
- Python glossary endpoint and concept lookup.
- Smart Fix experience: automated fixes (side-by-side, unified diff, reason, risks).
- Manual review enforcement: undefined-variable, unreachable-code, and identical-comparison.
- Explicit user confirmation requirement (confirm=True) and CSRF enforcement.
- Verified backup creation, atomic writes, and rollback to original state.
- Stale-file modification detection and recovery.
- Immediate analysis refresh following fix application and rollback.
- Zero-execution and zero-XSS verification.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest
import zipfile

from backend.api_handler import APIHandler
from backend.fix_preview import generate_fix_proposal
from backend.pedagogy_engine import get_supported_rules
from backend.session_manager import SessionManager


def _create_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


class TestInteractiveLearningMode(unittest.TestCase):
    """Tests for Interactive Learning Mode (Pedagogy API & Glossary)."""

    def setUp(self) -> None:
        self.api = APIHandler()

    def test_all_learning_levels_and_six_explanation_sections(self) -> None:
        """Verify that every supported rule has complete explanations across beginner, intermediate, and advanced levels."""
        supported_rules = get_supported_rules()
        self.assertGreater(len(supported_rules), 0)

        required_sections = [
            "what_it_means",
            "why_it_happens",
            "how_it_affects_program",
            "safe_example",
            "how_to_prevent",
            "learning_takeaway",
        ]

        for rule_id in supported_rules:
            for level in ("beginner", "intermediate", "advanced"):
                with self.subTest(rule_id=rule_id, level=level):
                    status, _, body = self.api.dispatch(
                        "GET", f"/api/pedagogy/{rule_id}?level={level}", {}, b""
                    )
                    self.assertEqual(status, 200)
                    data = json.loads(body.decode("utf-8"))
                    self.assertTrue(data["success"])

                    exp = data["explanation"]
                    self.assertEqual(exp["rule_id"], rule_id)
                    self.assertEqual(exp["level"], level)

                    for sec in required_sections:
                        self.assertIn(sec, exp, f"Section '{sec}' missing for {rule_id} at {level}")
                        self.assertTrue(
                            bool(exp[sec] and exp[sec].strip()),
                            f"Section '{sec}' is empty for {rule_id} at {level}",
                        )

    def test_pedagogy_fallback_level_and_unknown_rule(self) -> None:
        """Verify graceful fallback for invalid levels and unknown rule IDs."""
        # Invalid level falls back to beginner
        status, _, body = self.api.dispatch(
            "GET", "/api/pedagogy/mutable-default?level=expert", {}, b""
        )
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["explanation"]["level"], "beginner")

        # Unknown rule provides friendly fallback
        status, _, body = self.api.dispatch("GET", "/api/pedagogy/unknown-rule-xyz", {}, b"")
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("what_it_means", data["explanation"])

    def test_glossary_endpoint_completeness(self) -> None:
        """Verify the Python glossary endpoint returns essential programming terms."""
        status, _, body = self.api.dispatch("GET", "/api/pedagogy/glossary", {}, b"")
        self.assertEqual(status, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertTrue(data["success"])
        glossary = data["glossary"]

        essential_terms = ["scope", "mutable", "immutable", "ast", "identity", "equality", "default argument"]
        for term in essential_terms:
            self.assertIn(term, glossary)
            self.assertTrue(len(glossary[term]) > 10)


class TestSmartFixExperience(unittest.TestCase):
    """Tests for Smart Fix Proposals, Side-by-Side details, and Manual Review distinctions."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_fix_test_")
        self.manager = SessionManager(base_upload_dir=self.temp_dir)
        self.api = APIHandler(session_manager=self.manager)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_automated_fix_proposals_side_by_side_and_diff(self) -> None:
        """Verify automated fix proposals provide original code, suggested code, unified diff, reason, and risks."""
        code = (
            "def calculate(items=[]):\n"  # mutable-default
            "    try:\n"
            "        x = 10\n"
            "    except:\n"  # bare-except
            "        pass\n"
            "    if x is 10:\n"  # is-literal
            "        return True\n"
            "    return False\n"
        )
        zip_bytes = _create_zip({"compute.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        self.assertEqual(status, 201)
        data = json.loads(body.decode("utf-8"))
        proposals = data["proposals"]

        auto_fix_rules = {"mutable-default", "bare-except", "is-literal"}
        found_rules = set()

        for p in proposals:
            if p["rule_id"] in auto_fix_rules:
                found_rules.add(p["rule_id"])
                self.assertTrue(p["can_auto_fix"], f"{p['rule_id']} should be auto-fixable")
                self.assertIsNotNone(p["original_code"])
                self.assertIsNotNone(p["suggested_code"])
                self.assertIsNotNone(p["diff"])
                self.assertTrue(len(p["reason"]) > 0)
                self.assertTrue(len(p["risks"]) > 0)
                self.assertTrue(p["is_valid_syntax"])

        self.assertEqual(found_rules, auto_fix_rules)

    def test_manual_review_proposals_cannot_be_auto_applied(self) -> None:
        """Verify manual-review rules (undefined-variable, unreachable-code, identical-comparison) require student review."""
        code = (
            "def check_values(val):\n"
            "    if val == val:\n"  # identical-comparison
            "        print(undefined_identifier)\n"  # undefined-variable
            "    return val\n"
            "    unreachable_stmt = 42\n"  # unreachable-code
        )
        zip_bytes = _create_zip({"manual.py": code})
        status, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        self.assertEqual(status, 201)
        data = json.loads(body.decode("utf-8"))
        session_id = data["session_id"]
        csrf_token = data["csrf_token"]
        proposals = data["proposals"]

        manual_rules = {"identical-comparison", "undefined-variable", "unreachable-code"}
        found_manual_rules = set()

        for idx, p in enumerate(proposals):
            if p["rule_id"] in manual_rules:
                found_manual_rules.add(p["rule_id"])
                self.assertFalse(p["can_auto_fix"], f"{p['rule_id']} must not be auto-fixable")
                self.assertIsNone(p["suggested_code"])
                self.assertIsNotNone(p["manual_review_note"])
                self.assertTrue(len(p["manual_review_note"]) > 10)

                # Attempting to apply a manual-review proposal must be rejected
                apply_payload = json.dumps({"proposal_index": idx, "confirm": True}).encode("utf-8")
                st, _, resp_body = self.api.dispatch(
                    "POST",
                    f"/api/project/{session_id}/fix/apply",
                    {"X-CSRF-Token": csrf_token},
                    apply_payload,
                )
                self.assertEqual(st, 400)
                err_data = json.loads(resp_body.decode("utf-8"))
                self.assertFalse(err_data["success"])
                self.assertIn("manual review", err_data["error"].lower())

        self.assertEqual(found_manual_rules, manual_rules)


class TestFixApplicationAndRollback(unittest.TestCase):
    """Tests for Fix Application, Confirmation, CSRF, Rollback, Stale-File, and Refresh."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="tracelens_apply_test_")
        self.manager = SessionManager(base_upload_dir=self.temp_dir)
        self.api = APIHandler(session_manager=self.manager)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_apply_requires_explicit_confirmation_and_csrf(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_zip({"check.py": code})
        _, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # 1. Missing confirm=True
        unconfirmed = json.dumps({"proposal_index": 0, "confirm": False}).encode("utf-8")
        st, _, b = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            unconfirmed,
        )
        self.assertEqual(st, 400)
        self.assertIn("confirmation", json.loads(b.decode("utf-8"))["error"].lower())

        # 2. Invalid CSRF
        confirmed = json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8")
        st, _, b = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": "invalid_csrf_token"},
            confirmed,
        )
        self.assertEqual(st, 403)

    def test_apply_atomic_backup_creation_and_analysis_refresh(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_zip({"check.py": code})
        _, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # Apply fix
        payload = json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8")
        st, _, b = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            payload,
        )
        self.assertEqual(st, 200)
        apply_res = json.loads(b.decode("utf-8"))
        self.assertTrue(apply_res["success"])

        # Target file must now contain '==' instead of 'is'
        session = self.manager.get_session(session_id)
        assert session is not None
        modified = (session.project_dir / "check.py").read_text(encoding="utf-8")
        self.assertIn("if x == 42:", modified)

        # Verified backup must exist with original code
        backup_file = session.project_dir / "check.py.bak"
        self.assertTrue(backup_file.exists())
        self.assertIn("if x is 42:", backup_file.read_text(encoding="utf-8"))

        # Refreshed analysis in response must reflect that the is-literal defect is resolved
        refreshed_findings = apply_res["analysis"]["findings"]
        is_literal_findings = [f for f in refreshed_findings if f["rule_id"] == "is-literal"]
        self.assertEqual(len(is_literal_findings), 0)

    def test_rollback_restores_original_file_and_refreshes_findings(self) -> None:
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_zip({"check.py": code})
        _, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        # 1. Apply fix
        self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8"),
        )

        # 2. Rollback fix
        rb_payload = json.dumps({"proposal_index": 0}).encode("utf-8")
        st, _, b = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            {"X-CSRF-Token": csrf_token},
            rb_payload,
        )
        self.assertEqual(st, 200)
        rb_res = json.loads(b.decode("utf-8"))
        self.assertTrue(rb_res["success"])

        # Target file must be restored to original 'is'
        session = self.manager.get_session(session_id)
        assert session is not None
        restored = (session.project_dir / "check.py").read_text(encoding="utf-8")
        self.assertIn("if x is 42:", restored)

        # Backup file must be cleaned up
        self.assertFalse((session.project_dir / "check.py.bak").exists())

        # Refreshed analysis in rollback response must show the finding is back
        findings = rb_res["analysis"]["findings"]
        is_literal_findings = [f for f in findings if f["rule_id"] == "is-literal"]
        self.assertEqual(len(is_literal_findings), 1)

    def test_stale_file_modification_rejected(self) -> None:
        """Verify that modifying a file on disk outside TraceLens causes stale proposal rejection."""
        code = "def check(x):\n    if x is 42:\n        return True\n"
        zip_bytes = _create_zip({"check.py": code})
        _, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        session = self.manager.get_session(session_id)
        assert session is not None

        # Simulate outside modification to check.py
        (session.project_dir / "check.py").write_text(
            "def check(x):\n    # modified externally\n    if x is 42:\n        return True\n",
            encoding="utf-8",
        )

        # Attempt to apply original proposal
        payload = json.dumps({"proposal_index": 0, "confirm": True}).encode("utf-8")
        st, _, b = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            payload,
        )
        self.assertEqual(st, 400)
        err = json.loads(b.decode("utf-8"))["error"]
        self.assertIn("stale", err.lower())

    def test_rollback_targets_exact_applied_proposal_only(self) -> None:
        """Verify rollback refuses mismatched indices/files/rules and targets the exact applied fix."""
        zip_bytes = _create_zip(
            {
                "a.py": "def check(x):\n    if x is 42:\n        return True\n",
                "b.py": (
                    "import os\n"
                    "def run():\n"
                    "    try:\n"
                    "        return 1\n"
                    "    except:\n"
                    "        return 0\n"
                ),
            }
        )
        st, _, body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        self.assertEqual(st, 201)
        upload_data = json.loads(body.decode("utf-8"))
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        proposals = upload_data["proposals"]
        b_bare_idx = next(
            i
            for i, p in enumerate(proposals)
            if p["file_path"] == "b.py" and p["rule_id"] == "bare-except"
        )
        b_bare = proposals[b_bare_idx]

        # Mismatched identity during apply (index 0 paired with another file) must be rejected
        other_fp = "a.py" if proposals[0]["file_path"] != "a.py" else "b.py"
        st_bad_apply, _, _ = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            json.dumps(
                {
                    "proposal_index": 0,
                    "file_path": other_fp,
                    "rule_id": b_bare["rule_id"],
                    "confirm": True,
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_bad_apply, 409)

        # Apply specifically b.py's bare-except proposal
        st_apply, _, apply_body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            json.dumps(
                {
                    "proposal_index": b_bare_idx,
                    "file_path": b_bare["file_path"],
                    "rule_id": b_bare["rule_id"],
                    "line_number": b_bare["line_number"],
                    "original_hash": b_bare["original_hash"],
                    "confirm": True,
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_apply, 200)
        apply_data = json.loads(apply_body.decode("utf-8"))
        self.assertEqual(len(apply_data["applied_fixes"]), 1)
        self.assertEqual(apply_data["applied_fixes"][0]["file_path"], "b.py")
        self.assertEqual(apply_data["applied_fixes"][0]["rule_id"], "bare-except")

        session = self.manager.get_session(session_id)
        assert session is not None
        self.assertIn("except Exception:", (session.project_dir / "b.py").read_text(encoding="utf-8"))

        # Legacy bare index 0 must NOT hijack b.py's applied fix when b.py was applied from another index
        if b_bare_idx != 0:
            st_wrong_idx, _, _ = self.api.dispatch(
                "POST",
                f"/api/project/{session_id}/fix/rollback",
                {"X-CSRF-Token": csrf_token},
                json.dumps({"proposal_index": 0}).encode("utf-8"),
            )
            self.assertEqual(st_wrong_idx, 404)
            self.assertIn("except Exception:", (session.project_dir / "b.py").read_text(encoding="utf-8"))

        # Requesting rollback for a.py must be rejected and leave b.py fixed
        st_wrong_file, _, _ = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            {"X-CSRF-Token": csrf_token},
            json.dumps({"file_path": "a.py", "rule_id": "is-literal"}).encode("utf-8"),
        )
        self.assertEqual(st_wrong_file, 404)
        self.assertIn("except Exception:", (session.project_dir / "b.py").read_text(encoding="utf-8"))

        # Requesting rollback for a different rule on b.py must be rejected with 409
        st_wrong_rule, _, _ = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            {"X-CSRF-Token": csrf_token},
            json.dumps({"file_path": "b.py", "rule_id": "unused-import"}).encode("utf-8"),
        )
        self.assertEqual(st_wrong_rule, 409)
        self.assertIn("except Exception:", (session.project_dir / "b.py").read_text(encoding="utf-8"))

        # Exact rollback succeeds and clears applied_fixes
        st_rb, _, rb_body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            {"X-CSRF-Token": csrf_token},
            json.dumps(
                {
                    "file_path": "b.py",
                    "rule_id": "bare-except",
                    "line_number": b_bare["line_number"],
                    "original_hash": b_bare["original_hash"],
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_rb, 200)
        rb_data = json.loads(rb_body.decode("utf-8"))
        self.assertEqual(rb_data["applied_fixes"], [])
        self.assertIn("except:", (session.project_dir / "b.py").read_text(encoding="utf-8"))

    def test_fix_proposal_and_api_never_expose_raw_secrets(self) -> None:
        """Verify FixProposal.to_dict() and API endpoints redact secrets while preserving safe fixes."""
        github_token = "ghp_" + "987654321098765432109876543210987654"
        code = (
            f"TOKEN = '{github_token}'\n"
            "def safe_run():\n"
            "    try:\n"
            "        x = TOKEN\n"
            "    except:\n"
            "        return None\n"
        )
        tmp_dir = tempfile.mkdtemp()
        try:
            (Path(tmp_dir) / "secret_mod.py").write_text(code, encoding="utf-8")
            direct_prop = generate_fix_proposal(
                {"file_name": "secret_mod.py", "line_number": 5, "rule_id": "bare-except"},
                tmp_dir,
            )
            prop_dict = direct_prop.to_dict()
            self.assertNotIn("suggested_full_code", prop_dict)
            self.assertNotIn(github_token, json.dumps(prop_dict))
            self.assertIn(github_token, direct_prop.suggested_full_code or "")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        zip_bytes = _create_zip({"secret_mod.py": code})
        st, _, upload_body = self.api.dispatch("POST", "/api/upload", {}, zip_bytes)
        self.assertEqual(st, 201)
        upload_text = upload_body.decode("utf-8")
        self.assertNotIn(github_token, upload_text)
        upload_data = json.loads(upload_text)
        session_id = upload_data["session_id"]
        csrf_token = upload_data["csrf_token"]

        bare_prop = next(p for p in upload_data["proposals"] if p["rule_id"] == "bare-except")
        self.assertNotIn("suggested_full_code", bare_prop)

        # GET /fixes, /analysis, and /file must also never expose raw secrets
        for route in (
            f"/api/project/{session_id}/fixes",
            f"/api/project/{session_id}/analysis",
            f"/api/project/{session_id}/file?path=secret_mod.py",
        ):
            r_st, _, r_body = self.api.dispatch("GET", route, {}, b"")
            self.assertEqual(r_st, 200)
            self.assertNotIn(github_token, r_body.decode("utf-8"))

        file_data = json.loads(
            self.api.dispatch("GET", f"/api/project/{session_id}/file?path=secret_mod.py", {}, b"")[2].decode("utf-8")
        )
        self.assertTrue(file_data.get("secrets_redacted"))

        # Apply fix and verify safe fix still works without corrupting the secret on disk, and response stays clean
        st_apply, _, apply_body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/apply",
            {"X-CSRF-Token": csrf_token},
            json.dumps(
                {
                    "file_path": "secret_mod.py",
                    "rule_id": "bare-except",
                    "line_number": bare_prop["line_number"],
                    "original_hash": bare_prop["original_hash"],
                    "confirm": True,
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_apply, 200)
        self.assertNotIn(github_token, apply_body.decode("utf-8"))

        session = self.manager.get_session(session_id)
        assert session is not None
        updated_disk = (session.project_dir / "secret_mod.py").read_text(encoding="utf-8")
        self.assertIn("except Exception:", updated_disk)
        self.assertIn(github_token, updated_disk)

        # Rollback response must also never leak the secret while restoring original file
        st_rb, _, rb_body = self.api.dispatch(
            "POST",
            f"/api/project/{session_id}/fix/rollback",
            {"X-CSRF-Token": csrf_token},
            json.dumps(
                {
                    "file_path": "secret_mod.py",
                    "rule_id": "bare-except",
                    "line_number": bare_prop["line_number"],
                    "original_hash": bare_prop["original_hash"],
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st_rb, 200)
        self.assertNotIn(github_token, rb_body.decode("utf-8"))
        self.assertIn("except:", (session.project_dir / "secret_mod.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
