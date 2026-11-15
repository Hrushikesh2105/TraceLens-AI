"""TraceLens AI - Unit and Security Tests for Archive Extractor.

Verifies:
- Safe extraction of normal Python project archives.
- Anti-Zip-Slip directory traversal defenses (../, absolute paths, drive letters).
- Rejection of symlinks, hardlinks, and Windows reserved device names (CON, NUL, PRN).
- Enforcement of resource quotas (archive size, extracted size, single file, file count, zip bomb ratio).
- Duplicate entry collision protection.
- Cleanup of temporary or partially extracted files on failure.
- Zero execution of extracted source code.
"""

from __future__ import annotations

import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from backend.archive_extractor import (
    ArchiveExtractionError,
    ArchiveLimits,
    ArchiveSecurityError,
    extract_archive,
    validate_archive_member,
)


class TestArchiveExtractorNormal(unittest.TestCase):
    """Test normal valid project archive extractions."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_normal_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_sample_zip(self, files: dict[str, str]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return buf.getvalue()

    def test_normal_project_extraction(self):
        """Verify normal multi-file Python project extractions."""
        files = {
            "main.py": "print('hello world')\n",
            "utils/math_helper.py": "def add(a, b): return a + b\n",
            "data/config.json": '{"debug": true}\n',
        }
        zip_bytes = self._create_sample_zip(files)
        dest = self.temp_dir / "project"

        result = extract_archive(zip_bytes, destination_dir=dest)

        self.assertTrue(result["success"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["total_files"], 3)
        self.assertTrue((dest / "main.py").is_file())
        self.assertTrue((dest / "utils" / "math_helper.py").is_file())
        self.assertTrue((dest / "data" / "config.json").is_file())
        self.assertEqual((dest / "main.py").read_text(encoding="utf-8"), "print('hello world')\n")

    def test_managed_temporary_directory_creation(self):
        """Verify extract_archive creates an isolated temp directory when destination_dir is None."""
        files = {"app.py": "x = 42\n"}
        zip_bytes = self._create_sample_zip(files)

        result = extract_archive(zip_bytes, destination_dir=None)
        self.assertTrue(result["success"])
        self.assertIsNotNone(result["extracted_root"])

        extracted_root = Path(result["extracted_root"])
        self.assertTrue(extracted_root.exists())
        self.assertTrue((extracted_root / "app.py").is_file())

        # Cleanup
        shutil.rmtree(extracted_root, ignore_errors=True)

    def test_file_path_as_archive_source(self):
        """Verify extract_archive accepts a filesystem Path or path string."""
        files = {"script.py": "print('from file')\n"}
        zip_bytes = self._create_sample_zip(files)
        zip_path = self.temp_dir / "sample.zip"
        zip_path.write_bytes(zip_bytes)

        dest = self.temp_dir / "extracted_from_path"
        result = extract_archive(zip_path, destination_dir=dest)

        self.assertTrue(result["success"])
        self.assertTrue((dest / "script.py").is_file())


class TestArchiveExtractorZipSlipSecurity(unittest.TestCase):
    """Test defenses against directory traversal and Zip Slip attacks."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_slip_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_raw_zip(self, entries: list[tuple[str, str | bytes]]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, content in entries:
                if isinstance(content, str):
                    content = content.encode("utf-8")
                zf.writestr(name, content)
        return buf.getvalue()

    def test_zip_slip_parent_traversal(self):
        """Verify rejection of parent traversal '../' in member filenames."""
        malicious_zip = self._create_raw_zip([("../evil.py", "malicious_payload = True")])
        dest = self.temp_dir / "dest"

        result = extract_archive(malicious_zip, destination_dir=dest)

        self.assertFalse(result["success"])
        self.assertIn("Path traversal", result["error"])
        # Ensure evil.py was never created anywhere in temp_dir
        self.assertFalse((self.temp_dir / "evil.py").exists())
        self.assertFalse((dest / "evil.py").exists())

    def test_zip_slip_nested_parent_traversal(self):
        """Verify rejection of nested parent traversal 'sub/../../evil.py'."""
        malicious_zip = self._create_raw_zip([("sub/../../evil.py", "evil = 1")])
        dest = self.temp_dir / "dest"

        result = extract_archive(malicious_zip, destination_dir=dest)
        self.assertFalse(result["success"])
        self.assertIn("Path traversal", result["error"])

    def test_zip_slip_absolute_unix_path(self):
        """Verify rejection of absolute Unix paths starting with '/'."""
        malicious_zip = self._create_raw_zip([("/etc/shadow", "root:x")])
        dest = self.temp_dir / "dest"

        result = extract_archive(malicious_zip, destination_dir=dest)
        self.assertFalse(result["success"])
        self.assertIn("Absolute path forbidden", result["error"])

    def test_zip_slip_windows_drive_letter(self):
        """Verify rejection of Windows drive letter paths like 'C:/evil.py'."""
        malicious_zip = self._create_raw_zip([("C:/evil.py", "payload")])
        dest = self.temp_dir / "dest"

        result = extract_archive(malicious_zip, destination_dir=dest)
        self.assertFalse(result["success"])
        self.assertIn("Drive letter path forbidden", result["error"])

    def test_windows_reserved_device_names(self):
        """Verify rejection of reserved device names like CON, NUL, AUX, PRN, COM1."""
        reserved_candidates = [
            "con.py",
            "NUL.txt",
            "prn",
            "aux.json",
            "com1.py",
            "sub/nul/file.py",
        ]
        for name in reserved_candidates:
            with self.subTest(candidate=name):
                malicious_zip = self._create_raw_zip([(name, "bad data")])
                dest = self.temp_dir / f"dest_{name.replace('/', '_')}"
                result = extract_archive(malicious_zip, destination_dir=dest)
                self.assertFalse(result["success"])
                self.assertIn("Reserved device name forbidden", result["error"])

    def test_symlink_rejection(self):
        """Verify rejection of entries flagged as symbolic links."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("symlink_entry")
            # Set Unix symlink mode: 0o120000 in upper 16 bits
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")

        dest = self.temp_dir / "dest_symlink"
        result = extract_archive(buf.getvalue(), destination_dir=dest)

        self.assertFalse(result["success"])
        self.assertIn("Symbolic links forbidden", result["error"])

    def test_duplicate_entry_collision(self):
        """Verify rejection of duplicate entries targeting identical normalized paths."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("module.py", "v1 = 1")
            zf.writestr("module.py", "v2 = 2")

        dest = self.temp_dir / "dest_dup"
        result = extract_archive(buf.getvalue(), destination_dir=dest)
        self.assertFalse(result["success"])
        self.assertIn("Duplicate entry detected", result["error"])

    def test_empty_entry_name_rejection(self):
        """Verify rejection of empty or whitespace member names."""
        # Test whitespace name via zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("   ", "blank")

        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest_blank")
        self.assertFalse(result["success"])
        self.assertIn("empty or whitespace-only", result["error"])

        # Test empty name directly via validate_archive_member
        empty_info = zipfile.ZipInfo("")
        with self.assertRaises(ArchiveSecurityError):
            validate_archive_member(empty_info, self.temp_dir, ArchiveLimits(), 0, set())


class TestArchiveExtractorQuotasAndBombs(unittest.TestCase):
    """Test resource limits and Zip Bomb mitigation."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_quotas_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_max_archive_size_limit(self):
        """Verify rejection when the archive input size exceeds max_archive_size_bytes."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("file.txt", "a" * 200)

        raw_bytes = buf.getvalue()
        limits = ArchiveLimits(max_archive_size_bytes=len(raw_bytes) - 10)

        result = extract_archive(raw_bytes, destination_dir=self.temp_dir / "dest", limits=limits)
        self.assertFalse(result["success"])
        self.assertIn("exceeds limit", result["error"])

    def test_max_extracted_size_limit(self):
        """Verify rejection when cumulative uncompressed size exceeds max_extracted_size_bytes."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("f1.txt", "a" * 300)
            zf.writestr("f2.txt", "b" * 300)

        limits = ArchiveLimits(max_extracted_size_bytes=500)
        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest", limits=limits)
        self.assertFalse(result["success"])
        self.assertIn("exceeds maximum allowed cumulative size", result["error"])

    def test_max_single_file_size_limit(self):
        """Verify rejection when an individual file exceeds max_single_file_size_bytes."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("large.txt", "x" * 1000)

        limits = ArchiveLimits(max_single_file_size_bytes=500)
        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest", limits=limits)
        self.assertFalse(result["success"])
        self.assertIn("exceeds maximum allowed single file size", result["error"])

    def test_max_file_count_limit(self):
        """Verify rejection when entry count exceeds max_file_count."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(5):
                zf.writestr(f"file_{i}.txt", f"data {i}")

        limits = ArchiveLimits(max_file_count=3)
        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest", limits=limits)
        self.assertFalse(result["success"])
        self.assertIn("Archive contains too many entries", result["error"])

    def test_zip_bomb_compression_ratio_detection(self):
        """Verify rejection of entries with suspiciously high compression ratios."""
        buf = io.BytesIO()
        # Highly compressible data
        huge_zeroes = b"0" * 50000
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bomb.txt", huge_zeroes)

        # Allow 100KB extracted size, but restrict ratio to 10.0
        limits = ArchiveLimits(max_extracted_size_bytes=100000, max_compression_ratio=10.0)
        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest", limits=limits)
        self.assertFalse(result["success"])
        self.assertIn("Potential Zip Bomb", result["error"])

    def test_cleanup_on_validation_failure(self):
        """Verify that partially extracted files are cleaned up if validation fails mid-archive."""
        dest = self.temp_dir / "dest_cleanup"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("valid.py", "x = 1")
            zf.writestr("../evil.py", "x = 2")

        result = extract_archive(buf.getvalue(), destination_dir=dest)
        self.assertFalse(result["success"])
        # atomic pre-validation ensures valid.py is never left orphaned on disk
        self.assertFalse((dest / "valid.py").exists())


class TestArchiveExtractorExecutionSafety(unittest.TestCase):
    """Test that extracted files are never executed or imported."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_exec_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_zero_code_execution_guarantee(self):
        """Verify that extracting source code with deliberate side-effects does not run it."""
        flag_file = self.temp_dir / "SHOULD_NOT_EXIST.txt"
        malicious_py = f"""import sys
with open(r"{flag_file}", "w") as f:
    f.write("HACKED")
raise SystemExit("MALICIOUS CODE EXECUTED")
"""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("payload.py", malicious_py)

        dest = self.temp_dir / "dest"
        result = extract_archive(buf.getvalue(), destination_dir=dest)

        self.assertTrue(result["success"])
        self.assertTrue((dest / "payload.py").is_file())
        # Confirm flag file was NOT created (no code execution took place)
        self.assertFalse(flag_file.exists())


class TestArchiveExtractorSecurityAudit(unittest.TestCase):
    """Focused audit tests for Windows path normalization, forged headers, and encryption."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="tracelens_test_audit_")).resolve()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_windows_trailing_dots_and_spaces_rejected(self):
        """Verify filenames with trailing dots or spaces are rejected (Win32 collision issue)."""
        for bad_name in ("module.py.", "module.py ", "sub./file.py", "sub /file.py"):
            with self.subTest(bad_name=bad_name):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr(bad_name, "content = 1")
                result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest")
                self.assertFalse(result["success"])
                self.assertTrue(
                    "Trailing dots and spaces forbidden" in result["error"]
                    or "whitespace forbidden" in result["error"]
                )

    def test_case_insensitive_file_dir_collision_rejected(self):
        """Verify file-to-directory case-insensitive collisions are blocked."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("sub/", "")
            zf.writestr("SUB", "colliding file")

        result = extract_archive(buf.getvalue(), destination_dir=self.temp_dir / "dest")
        self.assertFalse(result["success"])
        self.assertIn("File collides with existing directory", result["error"])

    def test_encrypted_zip_entry_rejected(self):
        """Verify encrypted entries (flag_bits & 0x1) are rejected immediately."""
        # 1. Test via validate_archive_member
        info = zipfile.ZipInfo("secret.py")
        info.flag_bits = 0x1
        with self.assertRaises(ArchiveSecurityError):
            validate_archive_member(info, self.temp_dir, ArchiveLimits(), 0, set())

        # 2. Test via binary zip with encrypted flag set
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("secret.py", "secret data")
        raw = bytearray(buf.getvalue())
        cd_idx = raw.find(b"PK\x01\x02")
        if cd_idx != -1:
            raw[cd_idx + 8] |= 0x01
        loc_idx = raw.find(b"PK\x03\x04")
        if loc_idx != -1:
            raw[loc_idx + 6] |= 0x01

        result = extract_archive(bytes(raw), destination_dir=self.temp_dir / "dest")
        self.assertFalse(result["success"])
        self.assertIn("Encrypted entries forbidden", result["error"])

    def test_forged_header_file_size_quota_enforced_at_runtime(self):
        """Verify single file quota is enforced dynamically when actual stream exceeds quota."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("forged.bin", b"A" * 50)  # Header declares 50 bytes

        dest = self.temp_dir / "dest_forged"
        limits = ArchiveLimits(
            max_single_file_size_bytes=2000,
            max_extracted_size_bytes=20000,
        )

        # Simulate a stream that actually decompresses to 10,000 bytes during streaming
        class MockZipExtFile(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass

        with patch("zipfile.ZipFile.open", return_value=MockZipExtFile(b"A" * 10000)):
            result = extract_archive(buf.getvalue(), destination_dir=dest, limits=limits)

        self.assertFalse(result["success"])
        self.assertIn("exceeded single file size quota during decompression", result["error"])
        # Verify file was cleaned up and does not remain on disk
        self.assertFalse((dest / "forged.bin").exists())


if __name__ == "__main__":
    unittest.main()
