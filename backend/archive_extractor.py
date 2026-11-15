"""TraceLens AI - Secure Archive Extractor Component.

Provides secure extraction of student Python project archives (ZIP format).
Enforces defense-in-depth protections against:
- Zip Slip (path traversal via `..`, absolute paths, drive letters, UNC paths)
- Zip Bombs (archive size, extracted size, single file size, file count, and compression ratio quotas)
- Symlink and hardlink escapes
- Unsafe / Windows reserved device names (e.g. CON, PRN, AUX, NUL, COM1-9, LPT1-9)
- Duplicate entry collisions

Extracted files are written strictly as non-executable static data.
"""

from __future__ import annotations

from dataclasses import dataclass
import io
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any
import zipfile

# Windows reserved device names that must never be created on disk
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "com1",
        "com2",
        "com3",
        "com4",
        "com5",
        "com6",
        "com7",
        "com8",
        "com9",
        "lpt1",
        "lpt2",
        "lpt3",
        "lpt4",
        "lpt5",
        "lpt6",
        "lpt7",
        "lpt8",
        "lpt9",
    }
)

# Drive letter pattern (e.g., C:, D:)
_DRIVE_LETTER_PATTERN = re.compile(r"^[a-zA-Z]:")


class ArchiveSecurityError(Exception):
    """Raised when an archive violates security constraints (Zip Slip, bomb, etc.)."""


class ArchiveExtractionError(Exception):
    """Raised when an archive is corrupted or cannot be processed."""


@dataclass(frozen=True)
class ArchiveLimits:
    """Configurable resource constraints for archive extraction."""

    max_archive_size_bytes: int = 10 * 1024 * 1024      # 10 MB compressed
    max_extracted_size_bytes: int = 25 * 1024 * 1024    # 25 MB uncompressed total
    max_single_file_size_bytes: int = 5 * 1024 * 1024    # 5 MB per single file
    max_file_count: int = 200                            # Maximum number of entries
    max_compression_ratio: float = 100.0                 # Max ratio uncompressed / compressed


def _is_windows_reserved_name(name: str) -> bool:
    """Check if a filename or path component is a reserved Windows device name."""
    stem = name.split(".")[0].lower()
    return stem in _WINDOWS_RESERVED_NAMES


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    """Check if a ZipInfo entry is flagged as a symbolic link."""
    # Unix file mode is stored in the upper 16 bits of external_attr
    mode = info.external_attr >> 16
    return (mode & 0o170000) == 0o120000


def validate_archive_member(
    info: zipfile.ZipInfo,
    dest_dir: Path,
    limits: ArchiveLimits,
    cumulative_bytes: int,
    seen_paths: set[str],
) -> tuple[Path, bool]:
    """Validate a single archive member for path safety, symlinks, and size constraints.

    Parameters:
        info: ZipInfo metadata of the member.
        dest_dir: Resolved target directory where the archive is being extracted.
        limits: Configured resource limits.
        cumulative_bytes: Bytes extracted so far.
        seen_paths: Set of normalized relative paths already processed in this archive.

    Returns:
        A tuple of `(resolved_target_path, is_directory)`.

    Raises:
        ArchiveSecurityError: If any security violation or quota breach is detected.
    """
    raw_name = info.filename
    if not raw_name or not raw_name.strip():
        raise ArchiveSecurityError("Archive contains an entry with an empty or whitespace-only name.")

    if raw_name != raw_name.strip():
        raise ArchiveSecurityError(f"Leading or trailing whitespace forbidden in entry name: '{raw_name}'")

    # 1. Normalize path separators to forward slash
    clean_name = raw_name.replace("\\", "/")

    # 2. Reject absolute paths, UNC paths, and Windows drive letters
    if clean_name.startswith("/") or clean_name.startswith("//"):
        raise ArchiveSecurityError(f"Absolute path forbidden in archive: '{raw_name}'")
    if _DRIVE_LETTER_PATTERN.match(clean_name):
        raise ArchiveSecurityError(f"Drive letter path forbidden in archive: '{raw_name}'")

    # 3. Reject directory traversal via '..' or null bytes
    if "\0" in clean_name:
        raise ArchiveSecurityError(f"Null byte detected in entry name: '{raw_name}'")

    parts = [p for p in clean_name.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ArchiveSecurityError(f"Path traversal ('..') forbidden in archive: '{raw_name}'")

    # 4. Check for trailing dots or spaces in path segments (Win32 namespace issue)
    for part in parts:
        if part.endswith(".") or part.endswith(" "):
            raise ArchiveSecurityError(
                f"Trailing dots and spaces forbidden in filename components: '{part}' in '{raw_name}'"
            )
        if _is_windows_reserved_name(part):
            raise ArchiveSecurityError(f"Reserved device name forbidden: '{part}' in '{raw_name}'")

    # 5. Check for symlinks and encrypted entries
    if _is_symlink(info):
        raise ArchiveSecurityError(f"Symbolic links forbidden in archive: '{raw_name}'")
    if info.flag_bits & 0x1:
        raise ArchiveSecurityError(f"Encrypted entries forbidden in archive: '{raw_name}'")

    # Check compression method validity
    if info.compress_type not in (
        zipfile.ZIP_STORED,
        zipfile.ZIP_DEFLATED,
        zipfile.ZIP_BZIP2,
        zipfile.ZIP_LZMA,
    ):
        raise ArchiveExtractionError(
            f"Unsupported compression method {info.compress_type} in '{raw_name}'"
        )

    is_dir = info.is_dir() or clean_name.endswith("/")
    norm_stem = "/".join(parts).lower()

    # 6. Check for duplicate entries and file-vs-directory collisions
    if is_dir:
        if f"file:{norm_stem}" in seen_paths:
            raise ArchiveSecurityError(f"Directory collides with existing file: '{raw_name}'")
        if f"dir:{norm_stem}" in seen_paths:
            raise ArchiveSecurityError(f"Duplicate entry detected in archive: '{raw_name}'")
        seen_paths.add(f"dir:{norm_stem}")
    else:
        if f"dir:{norm_stem}" in seen_paths:
            raise ArchiveSecurityError(f"File collides with existing directory: '{raw_name}'")
        if f"file:{norm_stem}" in seen_paths:
            raise ArchiveSecurityError(f"Duplicate entry detected in archive: '{raw_name}'")
        seen_paths.add(f"file:{norm_stem}")

    # 7. Resolve destination path and verify containment (Anti-Zip-Slip)
    target_path = (dest_dir / "/".join(parts)).resolve()
    if not target_path.is_relative_to(dest_dir):
        raise ArchiveSecurityError(
            f"Path traversal detected: '{raw_name}' resolves outside target directory."
        )

    # 8. Quota checks (for files only)
    if not is_dir:
        file_size = info.file_size
        if file_size > limits.max_single_file_size_bytes:
            raise ArchiveSecurityError(
                f"File '{raw_name}' exceeds maximum allowed single file size "
                f"({file_size} > {limits.max_single_file_size_bytes} bytes)."
            )

        if cumulative_bytes + file_size > limits.max_extracted_size_bytes:
            raise ArchiveSecurityError(
                f"Extracted content exceeds maximum allowed cumulative size "
                f"({cumulative_bytes + file_size} > {limits.max_extracted_size_bytes} bytes)."
            )

        # Check compression ratio for zip bomb defense
        compress_size = info.compress_size
        if compress_size > 0 and (file_size / compress_size) > limits.max_compression_ratio:
            raise ArchiveSecurityError(
                f"Suspicious compression ratio on '{raw_name}' "
                f"({file_size / compress_size:.1f} > {limits.max_compression_ratio}). Potential Zip Bomb."
            )

    return target_path, is_dir


def extract_archive(
    archive_source: str | Path | bytes | io.BytesIO,
    *,
    destination_dir: str | Path | None = None,
    limits: ArchiveLimits | None = None,
) -> dict[str, Any]:
    """Safely validate and extract a ZIP archive into a destination directory.

    If `destination_dir` is omitted, an isolated temporary directory is created
    and returned in `extracted_root`.

    Parameters:
        archive_source: Path to zip file, or raw bytes / BytesIO buffer.
        destination_dir: Target extraction folder. Created if it doesn't exist.
        limits: Optional custom ArchiveLimits (defaults to safe defaults).

    Returns:
        A structured dictionary:
        {
            "success": bool,
            "extracted_root": str | None,
            "extracted_files": list[str],
            "total_files": int,
            "total_bytes": int,
            "warnings": list[str],
            "error": str | None,
        }
    """
    if limits is None:
        limits = ArchiveLimits()

    empty_result: dict[str, Any] = {
        "success": False,
        "extracted_root": None,
        "extracted_files": [],
        "total_files": 0,
        "total_bytes": 0,
        "warnings": [],
        "error": None,
    }

    is_managed_temp = destination_dir is None
    temp_dir_to_clean: Path | None = None
    created_paths: list[Path] = []
    dest_path: Path | None = None

    try:
        # Step 1: Resolve destination directory
        if destination_dir is not None:
            dest_path = Path(destination_dir).resolve()
            dest_path.mkdir(parents=True, exist_ok=True)
        else:
            dest_path = Path(tempfile.mkdtemp(prefix="tracelens_extract_")).resolve()
            temp_dir_to_clean = dest_path

        empty_result["extracted_root"] = str(dest_path)

        # Step 2: Check input archive source size
        zip_obj: zipfile.ZipFile
        if isinstance(archive_source, (str, Path)):
            src_path = Path(archive_source).resolve()
            if not src_path.exists() or not src_path.is_file():
                empty_result["error"] = f"Archive file not found: {archive_source}"
                return empty_result

            archive_size = src_path.stat().st_size
            if archive_size > limits.max_archive_size_bytes:
                raise ArchiveSecurityError(
                    f"Archive file size exceeds limit ({archive_size} > {limits.max_archive_size_bytes} bytes)."
                )
            if archive_size == 0:
                raise ArchiveExtractionError("Archive file is empty (0 bytes).")

            try:
                zip_obj = zipfile.ZipFile(src_path, "r")
            except zipfile.BadZipFile as exc:
                raise ArchiveExtractionError(f"Invalid or corrupted ZIP archive: {exc}") from exc

        elif isinstance(archive_source, bytes):
            if len(archive_source) > limits.max_archive_size_bytes:
                raise ArchiveSecurityError(
                    f"Archive bytes size exceeds limit ({len(archive_source)} > {limits.max_archive_size_bytes} bytes)."
                )
            if len(archive_source) == 0:
                raise ArchiveExtractionError("Archive bytes are empty (0 bytes).")

            try:
                zip_obj = zipfile.ZipFile(io.BytesIO(archive_source), "r")
            except zipfile.BadZipFile as exc:
                raise ArchiveExtractionError(f"Invalid or corrupted ZIP archive: {exc}") from exc

        elif isinstance(archive_source, io.BytesIO):
            buffer_size = archive_source.getbuffer().nbytes
            if buffer_size > limits.max_archive_size_bytes:
                raise ArchiveSecurityError(
                    f"Archive buffer exceeds limit ({buffer_size} > {limits.max_archive_size_bytes} bytes)."
                )
            if buffer_size == 0:
                raise ArchiveExtractionError("Archive buffer is empty (0 bytes).")

            try:
                zip_obj = zipfile.ZipFile(archive_source, "r")
            except zipfile.BadZipFile as exc:
                raise ArchiveExtractionError(f"Invalid or corrupted ZIP archive: {exc}") from exc
        else:
            empty_result["error"] = f"Unsupported archive source type: {type(archive_source)}"
            return empty_result

        # Step 3: Validate member count
        infolist = zip_obj.infolist()
        if len(infolist) > limits.max_file_count:
            raise ArchiveSecurityError(
                f"Archive contains too many entries ({len(infolist)} > {limits.max_file_count})."
            )

        # Step 4: Validate all entries first before writing any file (atomic validation)
        seen_paths: set[str] = set()
        cumulative_bytes = 0
        validated_entries: list[tuple[zipfile.ZipInfo, Path, bool]] = []

        for info in infolist:
            target_path, is_dir = validate_archive_member(
                info,
                dest_dir=dest_path,
                limits=limits,
                cumulative_bytes=cumulative_bytes,
                seen_paths=seen_paths,
            )
            validated_entries.append((info, target_path, is_dir))
            if not is_dir:
                cumulative_bytes += info.file_size

        # Step 5: Safely extract members while dynamically monitoring written byte quotas
        extracted_rel_files: list[str] = []
        actual_cumulative_bytes = 0
        chunk_size = 64 * 1024

        try:
            for info, target_path, is_dir in validated_entries:
                if is_dir:
                    target_path.mkdir(parents=True, exist_ok=True)
                    created_paths.append(target_path)
                else:
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    created_paths.append(target_path)

                    file_bytes_written = 0
                    with zip_obj.open(info, "r") as source_fp:
                        with open(target_path, "wb") as dest_fp:
                            while True:
                                chunk = source_fp.read(chunk_size)
                                if not chunk:
                                    break
                                file_bytes_written += len(chunk)
                                actual_cumulative_bytes += len(chunk)

                                if file_bytes_written > limits.max_single_file_size_bytes:
                                    raise ArchiveSecurityError(
                                        f"File '{info.filename}' exceeded single file size quota during decompression "
                                        f"({file_bytes_written} > {limits.max_single_file_size_bytes} bytes)."
                                    )

                                if actual_cumulative_bytes > limits.max_extracted_size_bytes:
                                    raise ArchiveSecurityError(
                                        f"Extracted content exceeded cumulative size quota during decompression "
                                        f"({actual_cumulative_bytes} > {limits.max_extracted_size_bytes} bytes)."
                                    )

                                dest_fp.write(chunk)

                    rel_path = str(target_path.relative_to(dest_path)).replace("\\", "/")
                    extracted_rel_files.append(rel_path)
        finally:
            zip_obj.close()

        empty_result["success"] = True
        empty_result["extracted_files"] = extracted_rel_files
        empty_result["total_files"] = len(extracted_rel_files)
        empty_result["total_bytes"] = actual_cumulative_bytes
        empty_result["error"] = None
        return empty_result

    except (ArchiveSecurityError, ArchiveExtractionError) as exc:
        empty_result["error"] = str(exc)
        if dest_path is not None:
            _cleanup_failed_extraction(dest_path, is_managed_temp, temp_dir_to_clean, created_paths)
        return empty_result
    except Exception as exc:
        empty_result["error"] = f"Unexpected error during archive extraction: {exc}"
        if dest_path is not None:
            _cleanup_failed_extraction(dest_path, is_managed_temp, temp_dir_to_clean, created_paths)
        return empty_result


def _cleanup_failed_extraction(
    dest_path: Path,
    is_managed_temp: bool,
    temp_dir_to_clean: Path | None,
    created_paths: list[Path],
) -> None:
    """Clean up partially extracted artifacts upon validation or extraction failure."""
    try:
        if is_managed_temp and temp_dir_to_clean and temp_dir_to_clean.exists():
            shutil.rmtree(temp_dir_to_clean, ignore_errors=True)
        elif not is_managed_temp:
            # Only remove paths created in this specific extraction run
            for p in reversed(created_paths):
                try:
                    if p.is_file():
                        p.unlink(missing_ok=True)
                    elif p.is_dir():
                        p.rmdir()
                except Exception:
                    pass
    except Exception:
        pass
