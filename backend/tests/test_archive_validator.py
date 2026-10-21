"""Tests for ZIP archive security validation and safe extraction."""
import tempfile
from pathlib import Path
import pytest
from backend.app.services.archive_validator import (
    ArchiveBombError,
    ArchiveValidator,
    FileLimitExceededError,
    InvalidArchiveError,
    PathTraversalError,
)
from backend.tests.conftest import make_zip, make_zip_entries


def test_valid_archive_extraction():
    data = make_zip({
        "main.py": "print('hello')",
        "sub/module.py": "x = 42"
    })
    validator = ArchiveValidator()
    zf = validator.validate_zip_stream(data)

    with tempfile.TemporaryDirectory() as tmp_dir:
        extracted = validator.extract_safely(zf, Path(tmp_dir))
        assert len(extracted) == 2
        file_names = {p.name for p in extracted}
        assert "main.py" in file_names
        assert "module.py" in file_names


def test_reject_non_zip_file():
    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(b"This is not a zip archive!")


def test_reject_path_traversal_dotdot():
    data = make_zip({
        "../../evil.py": "import os; os.system('echo pwned')"
    })
    validator = ArchiveValidator()
    with pytest.raises(PathTraversalError) as exc_info:
        validator.validate_zip_stream(data)
    assert "Path traversal detected" in str(exc_info.value)


def test_reject_path_traversal_absolute_unix():
    data = make_zip({
        "/etc/passwd": "root:x:0:0"
    })
    validator = ArchiveValidator()
    with pytest.raises(PathTraversalError) as exc_info:
        validator.validate_zip_stream(data)
    assert "Illegal absolute path" in str(exc_info.value)


def test_reject_path_traversal_drive_letter_windows():
    data = make_zip({
        "C:/windows/system32/calc.exe": "binary"
    })
    validator = ArchiveValidator()
    with pytest.raises(PathTraversalError) as exc_info:
        validator.validate_zip_stream(data)
    assert "Illegal absolute path or drive letter" in str(exc_info.value)


def test_reject_file_count_limit_exceeded():
    # Set limit to 5 files and provide 6
    entries = {f"file_{i}.py": f"x = {i}" for i in range(6)}
    data = make_zip(entries)
    validator = ArchiveValidator(max_file_count=5)

    with pytest.raises(FileLimitExceededError) as exc_info:
        validator.validate_zip_stream(data)
    assert "exceeds the limit of 5" in str(exc_info.value)


def test_reject_single_file_size_limit():
    data = make_zip({
        "large_file.py": "A" * 5000
    })
    validator = ArchiveValidator(max_single_file_size=2000)

    with pytest.raises(FileLimitExceededError) as exc_info:
        validator.validate_zip_stream(data)
    assert "exceeds single file limit" in str(exc_info.value)


def test_reject_total_uncompressed_size_limit():
    data = make_zip({
        "file1.py": "A" * 3000,
        "file2.py": "B" * 3000
    })
    validator = ArchiveValidator(max_extracted_size=5000)

    with pytest.raises(ArchiveBombError) as exc_info:
        validator.validate_zip_stream(data)
    assert "exceeds limit" in str(exc_info.value)


def test_reject_archive_bomb_compression_ratio():
    # Highly compressible sequence (lots of zeroes)
    large_zeros = b"0" * (100 * 1024)  # 100KB uncompressed, compresses to a few hundred bytes
    data = make_zip({
        "zeros.txt": large_zeros
    })
    # Set max compression ratio low to trigger bomb detection
    validator = ArchiveValidator(max_compression_ratio=10.0, max_extracted_size=1024 * 1024)

    with pytest.raises(ArchiveBombError) as exc_info:
        validator.validate_zip_stream(data)
    assert "Suspicious compression ratio" in str(exc_info.value)


def test_reject_symlink_unix_metadata():
    import io
    import stat
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zi = zipfile.ZipInfo("symlink_entry")
        zi.create_system = 3  # Unix
        zi.external_attr = stat.S_IFLNK << 16  # Symlink mode
        zf.writestr(zi, "../target_outside")

    validator = ArchiveValidator()
    with pytest.raises(PathTraversalError) as exc_info:
        validator.validate_zip_stream(buf.getvalue())
    assert "Symbolic link entry rejected" in str(exc_info.value)


def test_symlink_windows_regular_file_allowed():
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zi = zipfile.ZipInfo("normal_file.py")
        zi.create_system = 0  # Windows FAT
        zi.external_attr = 0  # No unix mode bits
        zf.writestr(zi, "x = 42\n")

    validator = ArchiveValidator()
    zf_read = validator.validate_zip_stream(buf.getvalue())
    with tempfile.TemporaryDirectory() as td:
        extracted = validator.extract_safely(zf_read, Path(td))
        assert len(extracted) == 1
        assert extracted[0].name == "normal_file.py"


def test_reject_collision_file_then_dir():
    # File 'collision' followed by child 'collision/sub.py'
    data = make_zip({
        "collision": "file content",
        "collision/sub.py": "x = 1"
    })
    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    assert "collision" in str(exc_info.value).lower()
    # Confirm no local temp paths leaked
    assert "ai_test_agent" not in str(exc_info.value)
    assert "temp" not in str(exc_info.value).lower()


def test_reject_collision_dir_then_file():
    # Directory 'folder/' followed by file 'folder'
    data = make_zip({
        "folder/child.py": "x = 1",
        "folder": "conflicting file"
    })
    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    assert "collision" in str(exc_info.value).lower()


def test_reject_exact_duplicate_file_paths():
    """GAP-ARCH-001: Reject duplicate entries with identical normalized file paths before extraction."""
    data = make_zip_entries([
        ("main.py", "x = 1"),
        ("main.py", "x = 2"),
    ])
    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    err = str(exc_info.value).lower()
    assert "duplicate" in err or "collision" in err
    assert "main.py" in str(exc_info.value)
    # Ensure no local filesystem or temp paths leaked
    assert "temp" not in err


def test_reject_normalized_duplicate_file_paths():
    """GAP-ARCH-001: Reject duplicate entries with normalized redundant separators before extraction."""
    data = make_zip_entries([
        ("sub/module.py", "x = 1"),
        ("sub//module.py", "x = 2"),
    ])
    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    err = str(exc_info.value).lower()
    assert "duplicate" in err or "collision" in err


def test_reject_case_colliding_files():
    """RISK-CASE-001: Reject case-colliding file entries in both entry orders."""
    validator = ArchiveValidator()

    # Order 1: File.py then file.py
    data1 = make_zip_entries([
        ("File.py", "x = 1"),
        ("file.py", "x = 2"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info1:
        validator.validate_zip_stream(data1)
    err1 = str(exc_info1.value).lower()
    assert "collision" in err1 or "duplicate" in err1

    # Order 2: file.py then File.py
    data2 = make_zip_entries([
        ("file.py", "x = 2"),
        ("File.py", "x = 1"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info2:
        validator.validate_zip_stream(data2)
    err2 = str(exc_info2.value).lower()
    assert "collision" in err2 or "duplicate" in err2


def test_reject_case_colliding_file_and_dir_both_orders():
    """RISK-CASE-001: Reject case-colliding file and directory in both orders."""
    validator = ArchiveValidator()

    # File then Directory
    data1 = make_zip_entries([
        ("Conflict", "file content"),
        ("conflict/", b""),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info1:
        validator.validate_zip_stream(data1)
    assert "collision" in str(exc_info1.value).lower()

    # Directory then File
    data2 = make_zip_entries([
        ("Conflict/", b""),
        ("conflict", "file content"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info2:
        validator.validate_zip_stream(data2)
    assert "collision" in str(exc_info2.value).lower()


def test_reject_file_as_parent_collision_both_orders_and_case():
    """Cover file-as-parent collisions with exact and case-variant paths in both orders."""
    validator = ArchiveValidator()

    # 1. File then child file (exact & case)
    data1 = make_zip_entries([("parent", "file"), ("parent/child.py", "x = 1")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data1)

    data2 = make_zip_entries([("Parent", "file"), ("parent/child.py", "x = 1")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data2)

    # 2. Child file then file (exact & case)
    data3 = make_zip_entries([("parent/child.py", "x = 1"), ("parent", "file")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data3)

    data4 = make_zip_entries([("Parent/child.py", "x = 1"), ("parent", "file")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data4)

    # 3. File then child directory (exact & case)
    data5 = make_zip_entries([("parent", "file"), ("parent/child/", b"")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data5)

    data6 = make_zip_entries([("Parent", "file"), ("parent/child/", b"")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data6)

    # 4. Child directory then file (exact & case)
    data7 = make_zip_entries([("parent/child/", b""), ("parent", "file")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data7)

    data8 = make_zip_entries([("Parent/child/", b""), ("parent", "file")])
    with pytest.raises(InvalidArchiveError):
        validator.validate_zip_stream(data8)


def test_valid_windows_archive_preservation():
    """Verify ordinary Windows-created archives with backslashes and redundant directories pass."""
    data = make_zip_entries([
        ("folder/", b""),
        ("folder/", b""),  # duplicate directory entry
        ("folder\\sub\\module.py", "x = 1\n"),  # Windows backslash
        ("folder/sub2/mod2.py", "y = 2\n"),
        ("config.py", "PORT = 8000\n"),
        ("contact_us.py", "def contact(): pass\n"),
        ("null_checker.py", "def is_null(x): return x is None\n"),
    ])
    validator = ArchiveValidator()
    zf = validator.validate_zip_stream(data)

    with tempfile.TemporaryDirectory() as td:
        extracted = validator.extract_safely(zf, Path(td))
        assert len(extracted) == 5
        file_names = {p.name for p in extracted}
        assert "module.py" in file_names
        assert "mod2.py" in file_names
        assert "config.py" in file_names
        assert "contact_us.py" in file_names
        assert "null_checker.py" in file_names


def test_reject_windows_reserved_device_names():
    """Reject Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9) in any path segment."""
    validator = ArchiveValidator()

    reserved_samples = [
        "CON.py",
        "con.txt",
        "PRN.py",
        "aux",
        "AUX.py",
        "nul.py",
        "COM1.py",
        "com9.tar.gz",
        "LPT1.dat",
        "lpt5.py",
        "sub/CON/module.py",
        "sub/aux/script.py",
        "con .txt",  # trailing space variant before extension
        "aux. .py",
    ]

    for name in reserved_samples:
        data = make_zip_entries([(name, "print('bad')")])
        with pytest.raises(PathTraversalError) as exc_info:
            validator.validate_zip_stream(data)
        assert "Windows reserved device name" in str(exc_info.value)


def test_reject_trailing_dots_and_spaces():
    """Reject path components with trailing dots or spaces that alias on Windows."""
    validator = ArchiveValidator()

    trailing_samples = [
        "file.py ",       # trailing space in filename
        "file.py.",       # trailing dot in filename
        "folder /sub.py", # trailing space in directory segment
        "folder./sub.py", # trailing dot in directory segment
        "sub/file.py. ",  # trailing dot and space
    ]

    for name in trailing_samples:
        data = make_zip_entries([(name, "x = 1")])
        with pytest.raises(PathTraversalError) as exc_info:
            validator.validate_zip_stream(data)
        assert "Illegal trailing space or period" in str(exc_info.value)


def test_reject_unicode_nfc_nfd_composed_decomposed_collision():
    """Reject collisions between Unicode NFC (composed) and NFD (decomposed) forms."""
    import unicodedata

    nfc_name = unicodedata.normalize("NFC", "résumé.py")
    nfd_name = unicodedata.normalize("NFD", "résumé.py")
    assert nfc_name != nfd_name  # Ensure actual byte representation differs

    data = make_zip_entries([
        (nfc_name, "x = 1\n"),
        (nfd_name, "x = 2\n"),
    ])

    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    err = str(exc_info.value).lower()
    assert "duplicate" in err or "collision" in err


def test_reject_unicode_casefold_collision():
    """Reject collisions under Unicode casefold (e.g. German sharp S ß vs SS)."""
    # In Unicode: 'ß'.casefold() == 'ss'
    data = make_zip_entries([
        ("groß.py", "x = 1\n"),
        ("GROSS.PY", "x = 2\n"),
    ])

    validator = ArchiveValidator()
    with pytest.raises(InvalidArchiveError) as exc_info:
        validator.validate_zip_stream(data)
    err = str(exc_info.value).lower()
    assert "collision" in err


def test_mixed_separators_and_normalized_hierarchy_collisions():
    """Verify consistent normalization across mixed separators and hierarchy collisions."""
    validator = ArchiveValidator()

    # Mixed separators duplicate
    data1 = make_zip_entries([
        ("sub\\dir/file.py", "x = 1\n"),
        ("sub/dir\\file.py", "x = 2\n"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info1:
        validator.validate_zip_stream(data1)
    assert "duplicate" in str(exc_info1.value).lower() or "collision" in str(exc_info1.value).lower()

    # Mixed separators hierarchy collision (file then child)
    data2 = make_zip_entries([
        ("a\\b", "file content"),
        ("a/b\\child.py", "child content"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info2:
        validator.validate_zip_stream(data2)
    assert "collision" in str(exc_info2.value).lower()

    # Mixed separators hierarchy collision (child then file)
    data3 = make_zip_entries([
        ("a/b\\child.py", "child content"),
        ("a\\b", "file content"),
    ])
    with pytest.raises(InvalidArchiveError) as exc_info3:
        validator.validate_zip_stream(data3)
    assert "collision" in str(exc_info3.value).lower()


def test_zero_writes_on_rejection():
    """Verify that rejected archives write zero files or directories to the target directory."""
    import os
    import unicodedata

    nfc_name = unicodedata.normalize("NFC", "résumé.py")
    nfd_name = unicodedata.normalize("NFD", "résumé.py")

    malicious_archives = [
        # Traversal
        make_zip_entries([("../../evil.py", "bad")]),
        # Windows reserved device name
        make_zip_entries([("CON.py", "bad")]),
        # Trailing dot
        make_zip_entries([("file.py.", "bad")]),
        # Trailing space
        make_zip_entries([("file.py ", "bad")]),
        # Exact duplicate
        make_zip_entries([("dup.py", "1"), ("dup.py", "2")]),
        # Case collision
        make_zip_entries([("File.py", "1"), ("file.py", "2")]),
        # Unicode NFC/NFD collision
        make_zip_entries([(nfc_name, "1"), (nfd_name, "2")]),
        # File/directory collision
        make_zip_entries([("conflict", "file"), ("conflict/child.py", "child")]),
    ]

    validator = ArchiveValidator()

    for archive_bytes in malicious_archives:
        with tempfile.TemporaryDirectory() as td:
            target_path = Path(td)
            # Validation must reject before extraction
            with pytest.raises((PathTraversalError, InvalidArchiveError)):
                zf = validator.validate_zip_stream(archive_bytes)
                validator.extract_safely(zf, target_path)

            # Confirm zero files or directories were written
            assert os.listdir(target_path) == [], f"Files leaked in target directory for rejected archive!"


