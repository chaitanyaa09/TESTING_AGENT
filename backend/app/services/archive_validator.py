import io
import os
import posixpath
import unicodedata
import zipfile
from pathlib import Path
from typing import List, Tuple
from backend.app.config import settings


# Windows reserved device names (cannot be used as file or directory stems regardless of extension)
WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


class ArchiveSecurityError(Exception):
    """Base exception for archive security violations."""
    pass



class PathTraversalError(ArchiveSecurityError):
    """Raised when an archive member attempts directory traversal."""
    pass


class ArchiveBombError(ArchiveSecurityError):
    """Raised when an archive exceeds compression ratio or size limits."""
    pass


class FileLimitExceededError(ArchiveSecurityError):
    """Raised when an archive exceeds the maximum file count or file size limit."""
    pass


class InvalidArchiveError(ArchiveSecurityError):
    """Raised when uploaded file is not a valid ZIP archive."""
    pass


class ArchiveValidator:
    """Validates and extracts ZIP archives safely without executing code."""

    def __init__(
        self,
        max_upload_size: int = settings.MAX_UPLOAD_SIZE_BYTES,
        max_extracted_size: int = settings.MAX_EXTRACTED_SIZE_BYTES,
        max_file_count: int = settings.MAX_FILE_COUNT,
        max_single_file_size: int = settings.MAX_SINGLE_FILE_SIZE_BYTES,
        max_compression_ratio: float = settings.MAX_COMPRESSION_RATIO,
    ):
        self.max_upload_size = max_upload_size
        self.max_extracted_size = max_extracted_size
        self.max_file_count = max_file_count
        self.max_single_file_size = max_single_file_size
        self.max_compression_ratio = max_compression_ratio

    def validate_zip_stream(self, file_bytes: bytes) -> zipfile.ZipFile:
        """
        Validates raw bytes before and during header inspection.
        Raises specific security exceptions on violations.
        """
        if len(file_bytes) > self.max_upload_size:
            raise FileLimitExceededError(
                f"Upload size ({len(file_bytes)} bytes) exceeds maximum allowed limit of {self.max_upload_size} bytes."
            )

        if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
            raise InvalidArchiveError("Uploaded file is not a valid ZIP archive.")

        try:
            zf = zipfile.ZipFile(io.BytesIO(file_bytes))
        except Exception as e:
            raise InvalidArchiveError(f"Corrupt or unreadable ZIP archive: {e}")

        members = zf.infolist()

        # 1. Enforce file count limit
        if len(members) > self.max_file_count:
            raise FileLimitExceededError(
                f"Archive contains {len(members)} entries, which exceeds the limit of {self.max_file_count}."
            )

        total_uncompressed = 0
        total_compressed = len(file_bytes)
        seen_files: dict[str, str] = {}
        seen_dirs: dict[str, str] = {}

        for member in members:
            # 2. Check path traversal and symlink attributes in member
            self.validate_member(member)

            # 3. Check individual file size limit
            if member.file_size > self.max_single_file_size:
                raise FileLimitExceededError(
                    f"File '{member.filename}' uncompressed size ({member.file_size} bytes) exceeds single file limit of {self.max_single_file_size} bytes."
                )

            total_uncompressed += member.file_size

            # 4. Canonical path representation and collision tracking
            clean_name = member.filename.replace("\\", "/")
            normalized = posixpath.normpath(clean_name).strip("/")
            if not normalized or normalized == ".":
                continue

            # Actual validated relative destination: NFC normalized
            dest_normalized = unicodedata.normalize("NFC", normalized)

            # Platform-independent comparison/collision key: Unicode NFC + casefold
            # Note: We keep dest_normalized distinct from its comparison key, and do not
            # claim to model every proprietary filesystem encoding or normalization rule.
            collision_key = dest_normalized.casefold()

            is_dir = (
                member.is_dir()
                or member.filename.endswith("/")
                or clean_name.endswith("/")
            )

            if is_dir:
                if collision_key in seen_files:
                    raise InvalidArchiveError(
                        f"Archive entry collision: directory '{member.filename}' conflicts with an existing file '{seen_files[collision_key]}'."
                    )
                # Verify that no parent component of this directory was declared as a regular file
                parent = posixpath.dirname(dest_normalized)
                while parent and parent != ".":
                    parent_key = parent.casefold()
                    if parent_key in seen_files:
                        raise InvalidArchiveError(
                            f"Archive entry collision: parent path component '{parent}' conflicts with an existing file '{seen_files[parent_key]}'."
                        )
                    if parent_key not in seen_dirs:
                        seen_dirs[parent_key] = parent
                    parent = posixpath.dirname(parent)

                if collision_key not in seen_dirs:
                    seen_dirs[collision_key] = member.filename
            else:
                if collision_key in seen_files:
                    existing = seen_files[collision_key]
                    existing_dest = unicodedata.normalize(
                        "NFC", posixpath.normpath(existing.replace("\\", "/")).strip("/")
                    )
                    if dest_normalized == existing_dest:
                        if member.filename == existing:
                            raise InvalidArchiveError(
                                f"Archive entry collision: duplicate file path detected '{member.filename}'."
                            )
                        else:
                            raise InvalidArchiveError(
                                f"Archive entry collision: normalized duplicate file path detected '{member.filename}' conflicting with '{existing}'."
                            )
                    else:
                        raise InvalidArchiveError(
                            f"Archive entry collision: case-insensitive collision detected between '{member.filename}' and '{existing}'."
                        )

                if collision_key in seen_dirs:
                    raise InvalidArchiveError(
                        f"Archive entry collision: file '{member.filename}' conflicts with an existing directory '{seen_dirs[collision_key]}'."
                    )

                # Verify that no parent component of this file was declared as a regular file
                parent = posixpath.dirname(dest_normalized)
                while parent and parent != ".":
                    parent_key = parent.casefold()
                    if parent_key in seen_files:
                        raise InvalidArchiveError(
                            f"Archive entry collision: parent path component '{parent}' conflicts with an existing file '{seen_files[parent_key]}'."
                        )
                    if parent_key not in seen_dirs:
                        seen_dirs[parent_key] = parent
                    parent = posixpath.dirname(parent)

                seen_files[collision_key] = member.filename

        # 5. Check total uncompressed size limit
        if total_uncompressed > self.max_extracted_size:
            raise ArchiveBombError(
                f"Total uncompressed archive size ({total_uncompressed} bytes) exceeds limit of {self.max_extracted_size} bytes."
            )

        # 6. Check compression ratio (Zip bomb defense)
        if total_compressed > 0:
            ratio = total_uncompressed / total_compressed
            if ratio > self.max_compression_ratio:
                raise ArchiveBombError(
                    f"Suspicious compression ratio {ratio:.1f}:1 exceeds safety threshold of {self.max_compression_ratio}:1."
                )

        return zf

    def validate_member(self, member: zipfile.ZipInfo) -> None:
        """Validates filename traversal, Windows reserved names, and Unix file mode symlink attributes."""
        self.validate_member_name(member.filename)

        # Inspect upper 16 bits of external_attr for Unix mode bits
        # stat.S_IFLNK = 0o120000
        unix_mode = member.external_attr >> 16
        if (unix_mode & 0o170000) == 0o120000:
            raise PathTraversalError(
                f"Symbolic link entry rejected: '{member.filename}'"
            )

    def validate_member_name(self, filename: str) -> None:
        """
        Detects directory traversal patterns, absolute paths, Windows drive letters,
        Windows reserved device names, and trailing dots/spaces in filenames.
        Rejects unsafe paths without silently rewriting them.
        """
        # Normalize separators
        clean_name = filename.replace("\\", "/")

        # Check for absolute paths or drive letters
        if clean_name.startswith("/") or ":" in clean_name:
            raise PathTraversalError(
                f"Illegal absolute path or drive letter in archive entry: '{filename}'"
            )

        # Split into path components to validate each segment before any normalization
        raw_parts = [p for p in clean_name.split("/") if p]
        for part in raw_parts:
            if part == "..":
                raise PathTraversalError(
                    f"Path traversal detected ('..' sequence) in archive entry: '{filename}'"
                )

            # Reject path components with trailing dots or spaces that could alias on Windows
            if part != "." and (part.endswith(" ") or part.endswith(".")):
                raise PathTraversalError(
                    f"Illegal trailing space or period in archive entry path component: '{filename}'"
                )

            # Reject Windows reserved device names in every path component, including with extensions
            # e.g., CON, CON.txt, aux.py, LPT1.dat, and trailing dot/space variants like 'CON .'
            stem = part.rstrip(". ").split(".")[0].rstrip(" ").upper()
            if stem in WINDOWS_RESERVED_NAMES:
                raise PathTraversalError(
                    f"Windows reserved device name '{stem}' detected in archive entry: '{filename}'"
                )

        parts = Path(clean_name).parts
        if ".." in parts:
            raise PathTraversalError(
                f"Path traversal detected ('..' sequence) in archive entry: '{filename}'"
            )

    def extract_safely(self, zf: zipfile.ZipFile, target_dir: Path) -> List[Path]:
        """
        Extracts verified members into target directory.
        Strictly verifies resolved destinations and monitors actual extracted bytes.
        """
        target_dir = target_dir.resolve()
        extracted_paths: List[Path] = []
        actual_total_bytes = 0

        for member in zf.infolist():
            self.validate_member(member)

            # Construct canonical target path using identical normalization
            clean_name = member.filename.replace("\\", "/")
            normalized = posixpath.normpath(clean_name).strip("/")
            if not normalized or normalized == ".":
                continue

            dest_normalized = unicodedata.normalize("NFC", normalized)
            dest_path = (target_dir / dest_normalized).resolve()

            # Verify resolved path is strictly within target_dir
            try:
                dest_path.relative_to(target_dir)
            except ValueError:
                raise PathTraversalError(
                    f"Path resolution escaped sandbox boundary for '{member.filename}'"
                )

            # Skip directory entries after creating them safely
            is_dir = (
                member.is_dir()
                or member.filename.endswith("/")
                or clean_name.endswith("/")
            )
            if is_dir:
                try:
                    if dest_path.exists() and not dest_path.is_dir():
                        raise InvalidArchiveError(
                            f"Archive collision: directory '{member.filename}' conflicts with an existing file."
                        )
                    dest_path.mkdir(parents=True, exist_ok=True)
                except OSError:
                    raise InvalidArchiveError(
                        f"Failed to safely create directory for '{member.filename}' due to file system conflict."
                    )
                continue

            # Ensure parent directories exist without colliding with existing files
            try:
                if dest_path.parent.exists() and not dest_path.parent.is_dir():
                    raise InvalidArchiveError(
                        f"Archive collision: parent path component for '{member.filename}' is a file, not a directory."
                    )
                if dest_path.exists():
                    if dest_path.is_dir():
                        raise InvalidArchiveError(
                            f"Archive collision: file '{member.filename}' conflicts with an existing directory."
                        )
                    raise InvalidArchiveError(
                        f"Archive collision: file '{member.filename}' already exists or conflicts with an existing file."
                    )
                dest_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                raise InvalidArchiveError(
                    f"Failed to safely prepare directory for '{member.filename}' due to file system conflict."
                )

            # Extract file while monitoring actual written bytes against limits
            written_bytes = 0
            try:
                with zf.open(member) as source, open(dest_path, "wb") as target:
                    while chunk := source.read(64 * 1024):
                        written_bytes += len(chunk)
                        actual_total_bytes += len(chunk)

                        if written_bytes > self.max_single_file_size:
                            raise FileLimitExceededError(
                                f"File '{member.filename}' exceeded single file size limit during decompression."
                            )
                        if actual_total_bytes > self.max_extracted_size:
                            raise ArchiveBombError(
                                "Archive exceeded maximum extracted size limit during decompression."
                            )

                        target.write(chunk)
            except (ArchiveSecurityError, FileLimitExceededError, ArchiveBombError):
                raise
            except OSError:
                raise InvalidArchiveError(
                    f"Failed to safely extract archive entry '{member.filename}' due to file system conflict."
                )

            extracted_paths.append(dest_path)

        return extracted_paths
