"""Ruff linter integration service (read-only execution)."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple
from backend.app.config import settings
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


class RuffAnalyzer:
    """Executes Ruff in a read-only manner and normalizes findings."""

    def __init__(self, executable_path: Optional[str] = None):
        self.executable_path = self._locate_ruff(executable_path or settings.RUFF_EXECUTABLE)
        self.last_status: str = "idle" if self.executable_path else "unavailable"
        self.last_error: Optional[str] = None if self.executable_path else "Ruff executable is not available or not installed."

    def _locate_ruff(self, explicit_path: Optional[str]) -> Optional[str]:
        if explicit_path is not None:
            return explicit_path if os.path.isfile(explicit_path) else None

        # Check Python venv Scripts directory (Windows) or bin (Unix)
        py_dir = Path(sys.executable).parent
        for candidate in ["ruff.exe", "ruff"]:
            candidate_path = py_dir / candidate
            if candidate_path.is_file():
                return str(candidate_path)

        # Fallback to system PATH
        return shutil.which("ruff")

    def is_available(self) -> bool:
        return self.executable_path is not None

    def get_version(self) -> Optional[str]:
        if not self.executable_path:
            return None
        try:
            res = subprocess.run(
                [self.executable_path, "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5
            )
            if res.returncode == 0:
                return res.stdout.strip()
        except Exception:
            pass
        return None

    def analyze_directory(self, target_dir: Path, project_root: Path) -> List[Finding]:
        """
        Runs `ruff check` on the project directory with JSON output format.
        Does NOT modify files and does not execute project code.
        Explicitly tracks execution status and failures without fabricating source line numbers.
        """
        if not self.executable_path:
            self.last_status = "unavailable"
            self.last_error = "Ruff executable is not available or not installed."
            return []

        findings: List[Finding] = []

        try:
            cmd = [
                self.executable_path,
                "check",
                str(target_dir),
                "--output-format", "json",
                "--no-fix",
                "--exit-zero"
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                cwd=str(target_dir)
            )

            if result.returncode != 0:
                self.last_status = "process_error"
                stderr_snippet = result.stderr.strip()[:200] if result.stderr else ""
                self.last_error = f"Ruff process failed with exit code {result.returncode}. {stderr_snippet}".strip()
                return []

            stdout = result.stdout.strip()
            if not stdout:
                self.last_status = "success"
                self.last_error = None
                return findings

            try:
                data = json.loads(stdout)
            except json.JSONDecodeError as jde:
                self.last_status = "invalid_output"
                self.last_error = f"Failed to parse Ruff output as JSON: {jde}"
                return []

            if not isinstance(data, list):
                self.last_status = "invalid_output"
                self.last_error = "Ruff JSON output is not a list."
                return []

            for item in data:
                raw_filename = item.get("filename", "")
                try:
                    rel_path = Path(raw_filename).resolve().relative_to(project_root.resolve()).as_posix()
                except Exception:
                    rel_path = Path(raw_filename).name

                code = item.get("code") or "RUFF"
                rule_name = f"ruff:{code}"
                location = item.get("location", {})
                end_location = item.get("end_location", {})

                start_line = max(1, location.get("row", 1))
                start_col = max(1, location.get("column", 1))
                end_line = max(start_line, end_location.get("row", start_line))
                end_col = max(1, end_location.get("column", start_col))
                if end_line == start_line and end_col < start_col:
                    end_col = start_col

                msg = item.get("message", "Lint warning")
                severity = self._map_severity(code)

                # Extract fix if available from ruff
                fix_data = item.get("fix")
                suggested_fix = None
                if fix_data and isinstance(fix_data, dict):
                    suggested_fix = fix_data.get("message")

                # Get evidence line from file if possible
                evidence = self._get_line_evidence(project_root / rel_path, start_line)

                if severity == Severity.ERROR or code.endswith("E999"):
                    category = "syntax"
                elif code.startswith("S"):
                    category = "security"
                else:
                    category = "code_quality"

                findings.append(
                    Finding(
                        rule=rule_name,
                        source="ruff",
                        category=category,
                        finding_type="confirmed_defect",
                        severity=severity,
                        file_path=rel_path,
                        line=start_line,
                        end_line=end_line,
                        column=start_col,
                        end_column=end_col,
                        description=msg,
                        evidence=evidence[:400],
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix=suggested_fix
                    )
                )

            self.last_status = "success"
            self.last_error = None

        except subprocess.TimeoutExpired:
            self.last_status = "timeout"
            self.last_error = "Ruff linter execution timed out after 30 seconds."
        except Exception as e:
            self.last_status = "error"
            self.last_error = f"Unexpected error during Ruff execution: {type(e).__name__}: {str(e)}"

        return findings

    def analyze_directory_with_status(self, target_dir: Path, project_root: Path) -> Tuple[List[Finding], str, Optional[str]]:
        """Convenience method returning findings along with execution status and error detail."""
        findings = self.analyze_directory(target_dir, project_root)
        return findings, self.last_status, self.last_error

    def _map_severity(self, code: str) -> Severity:
        if not code:
            return Severity.WARNING
        code = code.upper()
        # Syntax/parse errors in Ruff (e.g. invalid-syntax, E999, syntax-error)
        if "SYNTAX" in code or code.startswith("E9") or code.startswith("F9"):
            return Severity.ERROR
        # Fatal/undefined names
        if code in {"F821", "F822", "F823", "F831"}:
            return Severity.ERROR
        # Style conventions (e.g. I001 isort, C901 complex structure, D docstrings)
        if (code.startswith("I") and len(code) == 4 and code[1:].isdigit()) or code.startswith("C") or code.startswith("D"):
            return Severity.CONVENTION
        if code.startswith("W"):
            return Severity.WARNING
        return Severity.WARNING

    def _get_line_evidence(self, file_path: Path, line_num: int) -> str:
        try:
            if not file_path.is_file():
                return ""
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                for idx, line in enumerate(f, 1):
                    if idx == line_num:
                        return line.rstrip("\r\n")
        except Exception:
            pass
        return ""
