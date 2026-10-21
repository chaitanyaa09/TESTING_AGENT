"""Tests for Ruff analyzer integration."""
from pathlib import Path
from backend.app.models.findings import Severity
from backend.app.services.ruff_analyzer import RuffAnalyzer


def test_ruff_availability():
    analyzer = RuffAnalyzer()
    # In this environment, Ruff was installed into venv
    assert analyzer.is_available() is True
    version = analyzer.get_version()
    assert version is not None
    assert "ruff" in version.lower()


def test_ruff_analyzer_on_syntax_error(fixtures_dir: Path):
    target = fixtures_dir / "syntax_errors"
    analyzer = RuffAnalyzer()
    findings = analyzer.analyze_directory(target, fixtures_dir)

    # Ruff should detect syntax errors or invalid syntax in syntax_errors fixtures
    assert len(findings) > 0
    sources = {f.source for f in findings}
    assert "ruff" in sources
    for f in findings:
        assert f.line >= 1
        assert f.file_path != ""


def test_ruff_analyzer_graceful_missing_binary(tmp_path: Path):
    analyzer = RuffAnalyzer(executable_path=str(tmp_path / "non_existent_ruff.exe"))
    assert analyzer.is_available() is False
    assert analyzer.get_version() is None
    findings = analyzer.analyze_directory(tmp_path, tmp_path)
    assert findings == []


def test_ruff_severity_mapping():
    analyzer = RuffAnalyzer()
    assert analyzer._map_severity("E999") == Severity.ERROR
    assert analyzer._map_severity("F821") == Severity.ERROR
    assert analyzer._map_severity("W291") == Severity.WARNING
    assert analyzer._map_severity("I001") == Severity.CONVENTION
    assert analyzer._map_severity("D100") == Severity.CONVENTION


def test_ruff_timeout_visibility(monkeypatch, tmp_path: Path):
    import subprocess
    analyzer = RuffAnalyzer()
    assert analyzer.is_available() is True

    def mock_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=30)

    monkeypatch.setattr(subprocess, "run", mock_run)
    findings = analyzer.analyze_directory(tmp_path, tmp_path)
    assert findings == []
    assert analyzer.last_status == "timeout"
    assert "timed out" in analyzer.last_error.lower()


def test_ruff_process_error_visibility(monkeypatch, tmp_path: Path):
    import subprocess
    analyzer = RuffAnalyzer()

    class MockCompletedProcess:
        returncode = 2
        stdout = ""
        stderr = "error: invalid configuration flag"

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: MockCompletedProcess())
    findings = analyzer.analyze_directory(tmp_path, tmp_path)
    assert findings == []
    assert analyzer.last_status == "process_error"
    assert "exit code 2" in analyzer.last_error


def test_ruff_invalid_json_visibility(monkeypatch, tmp_path: Path):
    import subprocess
    analyzer = RuffAnalyzer()

    class MockCompletedProcess:
        returncode = 0
        stdout = "Not valid JSON output from tool"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: MockCompletedProcess())
    findings = analyzer.analyze_directory(tmp_path, tmp_path)
    assert findings == []
    assert analyzer.last_status == "invalid_output"
    assert "Failed to parse Ruff output" in analyzer.last_error
