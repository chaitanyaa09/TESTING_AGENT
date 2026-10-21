"""AST-based Python syntax and structure analyzer."""
import ast
from pathlib import Path
import re
from typing import List, Optional
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


class ASTAnalyzer:
    """Performs static syntax analysis using Python's native AST parser (read-only, no execution)."""

    def _sanitize_error_detail(self, e: Exception, file_path: Path, project_root: Path) -> str:
        raw = str(e)
        try:
            raw = raw.replace(str(project_root), ".").replace(str(file_path), file_path.name)
        except Exception:
            pass
        raw = re.sub(r"[A-Za-z]:\\[^:\"\'\n\r]+", "<path>", raw)
        raw = re.sub(r"/(?:Users|home|tmp|var|private)/[^:\"\'\n\r]+", "<path>", raw)
        return f"{type(e).__name__}: {raw[:200]}"

    def analyze_file(self, file_path: Path, project_root: Path) -> List[Finding]:
        """
        Parses a single Python file using ast.parse without executing any code.
        Returns precise findings for any syntax or structural parse errors.
        """
        findings: List[Finding] = []
        rel_path = file_path.relative_to(project_root).as_posix()

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, project_root)
            findings.append(
                Finding(
                    rule="IO/ReadError",
                    source="ast",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Failed to read file contents: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Ensure file is valid UTF-8 text and has readable permissions."
                )
            )
            return findings

        lines = content.splitlines()

        # Parse AST
        try:
            tree = ast.parse(content, filename=rel_path)
            # Safe AST structural checks
            findings.extend(self._check_ast_structural_rules(tree, rel_path, lines))
        except SyntaxError as e:
            finding = self._create_syntax_error_finding(e, rel_path, lines)
            findings.append(finding)
        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, project_root)
            findings.append(
                Finding(
                    rule="AST/UnexpectedParseFailure",
                    source="ast",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"AST parse failure: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix=None
                )
            )

        return findings

    def _create_syntax_error_finding(self, err: SyntaxError, rel_path: str, lines: List[str]) -> Finding:
        line_num = max(1, err.lineno) if err.lineno is not None else 1
        end_line_num = max(line_num, err.end_lineno) if err.end_lineno is not None else line_num
        col = max(1, err.offset) if err.offset is not None else 1
        end_col = err.end_offset if err.end_offset is not None and err.end_offset > 0 else col
        if end_line_num == line_num and end_col < col:
            end_col = col

        # Determine evidence line
        if err.text:
            evidence_line = err.text.rstrip("\r\n")
        elif 1 <= line_num <= len(lines):
            evidence_line = lines[line_num - 1]
        else:
            evidence_line = ""

        # Determine specific rule and suggested fix
        error_type = type(err).__name__
        msg = err.msg or "Syntax error"
        rule = f"AST/{error_type}"

        suggested_fix = self._determine_suggested_fix(error_type, msg, evidence_line)

        return Finding(
            rule=rule,
            source="ast",
            category="syntax",
            finding_type="confirmed_defect",
            severity=Severity.ERROR,
            file_path=rel_path,
            line=line_num,
            end_line=end_line_num,
            column=col,
            end_column=end_col,
            description=f"{error_type}: {msg}",
            evidence=evidence_line[:400],
            confidence=Confidence.HIGH,
            status=FindingStatus.OPEN,
            suggested_fix=suggested_fix
        )

    def _determine_suggested_fix(self, error_type: str, msg: str, evidence: str) -> Optional[str]:
        msg_lower = msg.lower()

        if "expected ':'" in msg_lower:
            return "Append a missing colon ':' at the end of the header statement."
        if (
            "was never closed" in msg_lower
            or "unmatched" in msg_lower
            or "does not match" in msg_lower
            or "closing parenthesis" in msg_lower
            or "closing bracket" in msg_lower
        ):
            return "Verify that all brackets, parentheses, or string quotes are properly matched and closed."
        if error_type == "IndentationError":
            if "unexpected indent" in msg_lower:
                return "Remove unexpected leading whitespace and align indentation with the outer block."
            if "expected an indented block" in msg_lower:
                return "Add an indented code block (or 'pass') after the compound statement."
        if "invalid syntax" in msg_lower:
            return "Check for typographical errors, reserved keywords used as identifiers, or missing operators."
        if "duplicate argument" in msg_lower:
            return "Remove or rename the duplicated function argument."

        return None

    @staticmethod
    def _byte_offset_to_char_col(line_text: str, byte_offset: Optional[int]) -> Optional[int]:
        """
        Converts CPython AST 0-indexed UTF-8 byte offset to 1-indexed character column.
        Returns None if byte_offset is None.
        """
        if byte_offset is None:
            return None
        if not line_text:
            return byte_offset + 1
        line_bytes = line_text.encode("utf-8")
        b_clamped = min(max(0, byte_offset), len(line_bytes))
        return len(line_bytes[:b_clamped].decode("utf-8", errors="replace")) + 1

    @staticmethod
    def _byte_offset_to_char_end_col(line_text: str, end_byte_offset: Optional[int]) -> Optional[int]:
        """
        Converts CPython AST 0-indexed exclusive UTF-8 byte offset to 1-indexed inclusive character column.
        Returns None if end_byte_offset is None.
        """
        if end_byte_offset is None:
            return None
        if not line_text:
            return end_byte_offset
        line_bytes = line_text.encode("utf-8")
        b_clamped = min(max(0, end_byte_offset), len(line_bytes))
        return len(line_bytes[:b_clamped].decode("utf-8", errors="replace"))

    def _check_ast_structural_rules(self, tree: ast.AST, rel_path: str, lines: List[str]) -> List[Finding]:
        """Performs factual static checks on parsed AST nodes (no runtime execution)."""
        findings: List[Finding] = []

        for node in ast.walk(tree):
            # 1. Bare except:
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                line_num = getattr(node, "lineno", 1)
                start_line_text = lines[line_num - 1] if 1 <= line_num <= len(lines) else ""
                col_num = self._byte_offset_to_char_col(start_line_text, getattr(node, "col_offset", 0))
                end_line_num = getattr(node, "end_lineno", line_num)
                end_line_text = lines[end_line_num - 1] if 1 <= end_line_num <= len(lines) else ""
                end_col_num = self._byte_offset_to_char_end_col(end_line_text, getattr(node, "end_col_offset", None))
                if end_col_num is not None:
                    end_col_num = max(1, end_col_num)
                    if end_line_num == line_num and col_num is not None and end_col_num < col_num:
                        end_col_num = col_num
                evidence = start_line_text if start_line_text else "except:"
                findings.append(
                    Finding(
                        rule="AST/BareExcept",
                        source="ast",
                        category="code_quality",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=end_line_num,
                        column=col_num,
                        end_column=end_col_num,
                        description="Bare 'except:' catches all exceptions including system-exiting signals.",
                        evidence=evidence[:400],
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Catch specific exceptions (e.g. 'except Exception:' or specific error types)."
                    )
                )

            # 2. Duplicate dictionary keys (literal duplicates)
            elif isinstance(node, ast.Dict):
                seen_keys = {}
                for key_node in node.keys:
                    if key_node is not None and isinstance(key_node, ast.Constant):
                        key_val = key_node.value
                        line_num = getattr(key_node, "lineno", 1)
                        start_line_text = lines[line_num - 1] if 1 <= line_num <= len(lines) else ""
                        col_num = self._byte_offset_to_char_col(start_line_text, getattr(key_node, "col_offset", 0))
                        end_line_num = getattr(key_node, "end_lineno", line_num)
                        end_line_text = lines[end_line_num - 1] if 1 <= end_line_num <= len(lines) else ""
                        end_col_num = self._byte_offset_to_char_end_col(end_line_text, getattr(key_node, "end_col_offset", None))
                        if end_col_num is not None:
                            end_col_num = max(1, end_col_num)
                            if end_line_num == line_num and col_num is not None and end_col_num < col_num:
                                end_col_num = col_num
                        if key_val in seen_keys:
                            evidence = start_line_text if start_line_text else str(key_val)
                            findings.append(
                                Finding(
                                    rule="AST/DuplicateDictKey",
                                    source="ast",
                                    category="code_quality",
                                    finding_type="confirmed_defect",
                                    severity=Severity.WARNING,
                                    file_path=rel_path,
                                    line=line_num,
                                    end_line=end_line_num,
                                    column=col_num,
                                    end_column=end_col_num,
                                    description=f"Duplicate dictionary key '{key_val}' overwrites earlier key.",
                                    evidence=evidence[:400],
                                    confidence=Confidence.HIGH,
                                    status=FindingStatus.OPEN,
                                    suggested_fix="Remove duplicate dictionary key or adjust mapping."
                                )
                            )
                        else:
                            seen_keys[key_val] = line_num

        return findings
