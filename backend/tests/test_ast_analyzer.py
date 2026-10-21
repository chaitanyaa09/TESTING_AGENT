"""Tests for AST syntax analyzer and structural checking."""
from pathlib import Path
from backend.app.models.findings import Severity
from backend.app.services.ast_analyzer import ASTAnalyzer


def test_missing_colon_syntax_error(fixtures_dir: Path):
    file_path = fixtures_dir / "syntax_errors" / "missing_colon.py"
    analyzer = ASTAnalyzer()
    findings = analyzer.analyze_file(file_path, fixtures_dir)

    assert len(findings) == 1
    f = findings[0]
    assert f.source == "ast"
    assert f.severity == Severity.ERROR
    assert f.rule == "AST/SyntaxError"
    assert f.line == 1
    assert "calculate_sum(a, b)" in f.evidence
    assert f.suggested_fix is not None
    assert "colon" in f.suggested_fix.lower()


def test_unmatched_paren_syntax_error(fixtures_dir: Path):
    file_path = fixtures_dir / "syntax_errors" / "unmatched_paren.py"
    analyzer = ASTAnalyzer()
    findings = analyzer.analyze_file(file_path, fixtures_dir)

    assert len(findings) == 1
    f = findings[0]
    assert f.source == "ast"
    assert f.severity == Severity.ERROR
    assert f.rule == "AST/SyntaxError"
    assert f.line == 2
    assert "3 + 4" in f.evidence
    assert f.suggested_fix is not None


def test_bad_indent_error(fixtures_dir: Path):
    file_path = fixtures_dir / "syntax_errors" / "bad_indent.py"
    analyzer = ASTAnalyzer()
    findings = analyzer.analyze_file(file_path, fixtures_dir)

    assert len(findings) == 1
    f = findings[0]
    assert f.source == "ast"
    assert f.severity == Severity.ERROR
    assert f.rule == "AST/IndentationError"
    assert f.line == 2
    assert "x = 10" in f.evidence
    assert f.suggested_fix is not None
    assert "indent" in f.suggested_fix.lower()


def test_valid_project_ast_clean(fixtures_dir: Path):
    main_file = fixtures_dir / "valid_project" / "main.py"
    utils_file = fixtures_dir / "valid_project" / "utils.py"
    analyzer = ASTAnalyzer()

    findings_main = analyzer.analyze_file(main_file, fixtures_dir)
    findings_utils = analyzer.analyze_file(utils_file, fixtures_dir)

    assert len(findings_main) == 0
    assert len(findings_utils) == 0


def test_ast_bare_except_detection(tmp_path: Path):
    code_file = tmp_path / "bare_except.py"
    code_file.write_text("""
try:
    1 / 0
except:
    pass
""", encoding="utf-8")

    analyzer = ASTAnalyzer()
    findings = analyzer.analyze_file(code_file, tmp_path)

    bare_findings = [f for f in findings if f.rule == "AST/BareExcept"]
    assert len(bare_findings) == 1
    assert bare_findings[0].severity == Severity.WARNING
    assert bare_findings[0].line == 4


def test_ast_duplicate_dict_key_detection(tmp_path: Path):
    code_file = tmp_path / "dup_key.py"
    code_file.write_text("""
data = {
    "key": 1,
    "other": 2,
    "key": 3
}
""", encoding="utf-8")

    analyzer = ASTAnalyzer()
    findings = analyzer.analyze_file(code_file, tmp_path)

    dup_findings = [f for f in findings if f.rule == "AST/DuplicateDictKey"]
    assert len(dup_findings) == 1
    assert dup_findings[0].severity == Severity.WARNING
    assert dup_findings[0].line == 5
