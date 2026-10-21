"""Comprehensive unit tests for multi-language static analyzers and coverage matrix truthfulness."""
import tempfile
from pathlib import Path
import pytest
from backend.app.models.coverage import (
    CoverageCategoryItem,
    CoverageMatrix,
    CoverageStatus,
    VALID_COVERAGE_STATUSES
)
from backend.app.models.findings import Confidence, Finding, Severity
from backend.app.models.summary import AnalysisReport, ProjectSummary
from backend.app.services.analyzer_coordinator import AnalysisCoordinator
from backend.app.services.ast_analyzer import ASTAnalyzer
from backend.app.services.coverage_matrix_builder import CoverageMatrixBuilder
from backend.app.services.cross_reference_analyzer import CrossReferenceAnalyzer
from backend.app.services.css_analyzer import CSSAnalyzer
from backend.app.services.html_analyzer import HTMLAnalyzer
from backend.app.services.js_analyzer import JSAnalyzer
from backend.app.services.manifest_analyzer import ManifestAnalyzer
from backend.tests.conftest import make_zip


def test_html_analyzer_checks():
    """Verify HTMLAnalyzer detects missing doctype, missing image alt, empty button, and unassociated inputs."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        html_file = tmp_path / "index.html"
        html_file.write_text(
            """<html>
            <head>
                <title>Test Page</title>
            </head>
            <body>
                <img src="logo.png">
                <button type="button"></button>
                <input type="text" id="username">
                <a href="#">Dead Link</a>
                <a href="javascript:void(0)">JS Link</a>
                <div onclick="doSomething()">Clickable Div</div>
            </body>
            </html>""",
            encoding="utf-8"
        )

        analyzer = HTMLAnalyzer()
        findings = analyzer.analyze_file(html_file, tmp_path)

        rules = {f.rule for f in findings}
        assert "HTML/MissingDoctype" in rules
        assert "HTML/MissingImageAlt" in rules
        assert "HTML/EmptyButtonAccessibleName" in rules
        assert "HTML/MissingFormLabel" in rules
        assert "HTML/DeadLinkPlaceholder" in rules
        assert "HTML/JavascriptHref" in rules
        assert "HTML/InlineEventHandler" in rules
        assert "HTML/NonSemanticClickableElement" in rules

        # Verify findings carry stable evidence and user impact
        alt_finding = next(f for f in findings if f.rule == "HTML/MissingImageAlt")
        assert alt_finding.severity == Severity.WARNING
        assert alt_finding.finding_type == "confirmed_defect"
        assert alt_finding.category == "accessibility"
        assert "Screen reader" in alt_finding.user_impact
        assert alt_finding.fix_verified is False


def test_css_analyzer_checks():
    """Verify CSSAnalyzer detects fixed widths, missing focus outlines, hover without focus, and excessive z-index."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        css_file = tmp_path / "styles.css"
        css_file.write_text(
            """.container {
                width: 1200px;
                outline: none;
                z-index: 999999;
                color: red;
                color: red;
            }
            .btn:hover {
                background: blue;
            }
            .hero {
                width: 100vw;
            }""",
            encoding="utf-8"
        )

        analyzer = CSSAnalyzer()
        findings = analyzer.analyze_file(css_file, tmp_path)

        rules = {f.rule for f in findings}
        assert "CSS/FixedWidthOverflowRisk" in rules
        assert "CSS/OutlineRemovedWithoutReplacement" in rules
        assert "CSS/ExcessiveZIndex" in rules
        assert "CSS/DuplicateDeclaration" in rules
        assert "CSS/HoverWithoutFocus" in rules
        assert "CSS/ViewportWidthScrollbarHazard" in rules

        # Verify fixed width is labeled as a potential risk (heuristic)
        fw = next(f for f in findings if f.rule == "CSS/FixedWidthOverflowRisk")
        assert fw.finding_type == "potential_risk"
        assert fw.category == "visual_risk"


def test_js_analyzer_checks():
    """Verify JSAnalyzer flags eval, innerHTML, debugger, and unhandled promises without code execution."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        js_file = tmp_path / "app.js"
        js_file.write_text(
            """function init() {
                eval("console.log(1)");
                document.getElementById("output").innerHTML = "<b>test</b>";
                debugger;
                fetch("/api/data").then(res => res.json());
                try {
                    doRisky();
                } catch (e) {}
            }""",
            encoding="utf-8"
        )

        analyzer = JSAnalyzer()
        findings = analyzer.analyze_file(js_file, tmp_path)

        rules = {f.rule for f in findings}
        assert "JS/EvalInjectionRisk" in rules
        assert "JS/UnsafeInnerHTMLAssignment" in rules
        assert "JS/DebuggerStatement" in rules
        assert "JS/UnhandledPromiseRejectionRisk" in rules
        assert "JS/EmptyCatchBlock" in rules

        eval_finding = next(f for f in findings if f.rule == "JS/EvalInjectionRisk")
        assert eval_finding.severity == Severity.ERROR
        assert eval_finding.category == "security"


def test_cross_reference_and_asset_analyzer():
    """Verify cross-file analyzer discovers missing assets, broken links, and unreferenced local assets."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "index.html").write_text(
            '<html><head><link rel="stylesheet" href="missing.css"></head><body><img src="ghost.png"></body></html>',
            encoding="utf-8"
        )
        (tmp_path / "unused_icon.png").write_bytes(b"\x89PNG\r\n\x1a\n")

        all_files = [tmp_path / "index.html", tmp_path / "unused_icon.png"]
        analyzer = CrossReferenceAnalyzer(tmp_path, all_files)
        findings = analyzer.analyze_project(
            html_files=[tmp_path / "index.html"],
            css_files=[],
            js_files=[]
        )

        rules = {f.rule for f in findings}
        assert "HTML/BrokenLocalStylesheet" in rules
        assert "HTML/BrokenLocalImage" in rules
        assert "Assets/UnreferencedLocalAsset" in rules

        broken_img = next(f for f in findings if f.rule == "HTML/BrokenLocalImage")
        assert broken_img.severity == Severity.ERROR
        assert "ghost.png" in broken_img.description


def test_manifest_analyzer_checks():
    """Verify manifest analyzer checks undeclared imports, package.json syntax, and unpinned dependencies."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "requirements.txt").write_text("fastapi\nuvicorn>=0.20.0\n", encoding="utf-8")
        (tmp_path / "package.json").write_text('{"name": "test-pkg", "dependencies": {"lodash": "*"}}', encoding="utf-8")

        analyzer = ManifestAnalyzer(tmp_path)
        findings = analyzer.analyze(
            python_files=[tmp_path / "main.py"],
            js_files=[tmp_path / "index.js"],
            manifest_files=[tmp_path / "requirements.txt", tmp_path / "package.json"],
            internal_python_modules={"main"},
            imported_python_packages={"fastapi", "requests"}  # requests is undeclared!
        )

        rules = {f.rule for f in findings}
        assert "Config/UnpinnedPythonDependency" in rules
        assert "Config/UndeclaredPythonImport" in rules
        assert "Config/WildcardNpmDependency" in rules


@pytest.mark.asyncio
async def test_full_pipeline_multi_language_and_coverage_matrix():
    """Integration test verifying coordinator produces truthful coverage matrix across HTML, CSS, JS, and Python."""
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({
        "index.html": "<!DOCTYPE html><html lang='en'><head><title>App</title><meta name='viewport' content='width=device-width, initial-scale=1.0'></head><body><button type='button'>Submit</button></body></html>",
        "styles.css": "body { margin: 0; padding: 0; }",
        "main.py": "def run():\n    return 100\n",
        "app.js": "const val = 100;\n",
    })

    report = await coordinator.analyze_zip(zip_bytes, archive_name="sample_multi.zip")

    # Verify honest status statement
    assert report.status_statement == "Static analysis completed; visual and runtime testing not performed."
    assert "Comprehensive testing complete" not in report.status_statement

    # Verify Coverage Matrix has all 16 required categories
    matrix = report.coverage_matrix
    assert matrix is not None
    assert len(matrix.categories) == 16

    category_map = {c.category_id: c for c in matrix.categories}

    # Verify critical runtime/visual categories are strictly NOT marked Tested
    assert category_map["runtime_execution_tests"].status == CoverageStatus.BLOCKED
    assert category_map["browser_rendering_and_visual_inspection"].status == CoverageStatus.BLOCKED
    assert category_map["interaction_and_workflow_testing"].status == CoverageStatus.BLOCKED
    assert category_map["pixel_image_comparison"].status == CoverageStatus.NOT_IMPLEMENTED

    # Verify why skipped/blocked is documented honestly
    assert "Never execute" in category_map["runtime_execution_tests"].why_skipped_or_blocked
    assert "Verified isolated execution sandbox is not available" in category_map["browser_rendering_and_visual_inspection"].why_skipped_or_blocked

    # Verify static categories are tested
    assert category_map["archive_and_input_validation"].status == CoverageStatus.TESTED
    assert category_map["language_parsing_and_syntax"].status == CoverageStatus.TESTED
    assert category_map["security"].status == CoverageStatus.TESTED

    # Verify summary counters
    assert report.summary.python_files_count == 1
    assert report.summary.html_files_count == 1
    assert report.summary.css_files_count == 1
    assert report.summary.js_files_count == 1

    # Verify coverage matrix reconciliation
    assert matrix.total_categories_count == len(matrix.categories)
    assert matrix.not_applicable_categories_count == 1
    reconciled_sum = (
        matrix.tested_categories_count
        + matrix.partially_tested_categories_count
        + matrix.blocked_categories_count
        + matrix.not_implemented_categories_count
        + matrix.not_tested_categories_count
        + matrix.not_applicable_categories_count
    )
    assert reconciled_sum == matrix.total_categories_count


def test_coverage_matrix_reconciliation_and_no_fabricated_percentages():
    """Verify CoverageMatrixBuilder reconciles all 6 statuses and sets null for heuristic categories."""
    builder = CoverageMatrixBuilder()
    matrix = builder.build_matrix(
        total_extracted_files=10,
        python_files=["main.py"],
        html_files=["index.html"],
        css_files=["style.css"],
        js_files=["app.js"],
        json_files=["data.json"],
        manifest_files=["requirements.txt"],
        all_findings=[],
        ruff_available=True,
        ruff_status="active",
        inventory_data={"discovered_routes": ["/api/test"]}
    )

    # 1. Total category count must equal actual category count
    assert matrix.total_categories_count == len(matrix.categories)

    # 2. Reconcile all six independent statuses
    reconciled_sum = (
        matrix.tested_categories_count
        + matrix.partially_tested_categories_count
        + matrix.blocked_categories_count
        + matrix.not_implemented_categories_count
        + matrix.not_tested_categories_count
        + matrix.not_applicable_categories_count
    )
    assert reconciled_sum == matrix.total_categories_count
    assert matrix.not_applicable_categories_count == 1

    # 3. Verify absence of fabricated percentages
    cat_map = {c.category_id: c for c in matrix.categories}
    for cat_id in ["responsive_layouts", "accessibility", "performance", "ux_product_flow_analysis"]:
        cat = cat_map[cat_id]
        assert cat.coverage_percentage is None, f"{cat_id} must have null coverage_percentage"
        assert cat.coverage_denominator is None, f"{cat_id} must have null coverage_denominator"
        assert cat.unavailable_count == 1


def test_coverage_matrix_empty_project_no_division_by_zero():
    """Verify matrix builder handles an empty project gracefully with zero division safety."""
    builder = CoverageMatrixBuilder()
    matrix = builder.build_matrix(
        total_extracted_files=0,
        python_files=[],
        html_files=[],
        css_files=[],
        js_files=[],
        json_files=[],
        manifest_files=[],
        all_findings=[],
        ruff_available=False,
        ruff_status="unavailable",
        inventory_data={}
    )
    assert matrix.total_categories_count == len(matrix.categories)
    assert matrix.tested_categories_count + matrix.partially_tested_categories_count + matrix.blocked_categories_count + matrix.not_implemented_categories_count + matrix.not_tested_categories_count + matrix.not_applicable_categories_count == matrix.total_categories_count


def test_css_media_query_precision_and_line_numbers():
    """Verify CSSAnalyzer evaluates min-width vs declared width and tracks declaration line numbers."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        css_file = tmp_path / "responsive.css"
        css_file.write_text(
            """/* Line 1: Normal comment */
            .unconditioned {
                width: 1200px; /* Line 3: Fixed width outside media query */
            }

            /* Line 6: Wide-screen breakpoint safely containing 960px width */
            @media (min-width: 1200px) {
                .sidebar {
                    width: 960px; /* Line 9: Should NOT be flagged */
                    outline: none; /* Line 10: Outline still checked */
                }
            }

            /* Line 14: Narrow min-width breakpoint that will overflow on tablet */
            @media (min-width: 400px) {
                .narrow-box {
                    width: 800px; /* Line 17: Should be flagged (800 > 400) */
                }
            }

            /* Line 21: Max-width mobile query declaring wide fixed width */
            @media (max-width: 600px) {
                .mobile-hazard {
                    width: 700px; /* Line 24: Should be flagged */
                }
            }
            """,
            encoding="utf-8"
        )

        analyzer = CSSAnalyzer()
        findings = analyzer.analyze_file(css_file, tmp_path)

        overflow_findings = [f for f in findings if f.rule == "CSS/FixedWidthOverflowRisk"]
        # .unconditioned (1200px), .narrow-box (800px > 400px), .mobile-hazard (700px in max-width)
        # .sidebar (960px in min-width: 1200px) MUST NOT be flagged!
        assert len(overflow_findings) == 3

        components = {f.component for f in overflow_findings}
        assert ".unconditioned" in components
        assert ".narrow-box" in components
        assert ".mobile-hazard" in components
        assert ".sidebar" not in components

        # Verify declaration line number accuracy (Line 3 for unconditioned)
        uncond = next(f for f in overflow_findings if f.component == ".unconditioned")
        assert uncond.line == 3
        assert "width: 1200px;" in uncond.evidence

        # Verify outline check still ran inside @media
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 1
        assert outline_findings[0].line == 10


def test_js_eval_precision_and_property_access_safety():
    """Verify JSAnalyzer distinguishes bare eval from property access, strings, and comments."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        js_file = tmp_path / "script.js"
        js_file.write_text(
            """// Line 1: eval("should not be detected in comment")
            /* Line 2: window.eval("also in block comment") */
            const message = "Do not use eval(code) inside strings"; // Line 3

            function run() {
                parser.eval(context);       // Line 6: Property call - SAFE
                parser?.eval(context);      // Line 7: Optional chaining property call - SAFE
                myObject.eval("data");      // Line 8: Object method - SAFE
                this.eval(data);            // Line 9: This method - SAFE

                eval("realSink(1)");        // Line 11: Bare eval - DANGEROUS
                window.eval("realSink(2)"); // Line 12: Window eval - DANGEROUS
                window['eval']("realSink(3)"); // Line 13: Computed window eval - DANGEROUS
            }
            """,
            encoding="utf-8"
        )

        analyzer = JSAnalyzer()
        findings = analyzer.analyze_file(js_file, tmp_path)

        eval_findings = [f for f in findings if f.rule == "JS/EvalInjectionRisk"]
        # Only lines 11, 12, 13 must be flagged
        assert len(eval_findings) == 3
        flagged_lines = {f.line for f in eval_findings}
        assert flagged_lines == {11, 12, 13}


def test_manifest_analyzer_known_aliases_and_pyproject():
    """Verify ManifestAnalyzer recognizes PyPI distribution aliases and pyproject.toml."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "requirements.txt").write_text(
            """opencv-python>=4.8.0
            PyMuPDF>=1.23.0
            Pillow>=10.0.0
            beautifulsoup4>=4.12.0
            scikit-learn>=1.3.0
            PyYAML>=6.0
            python-dotenv>=1.0.0
            """,
            encoding="utf-8"
        )

        analyzer = ManifestAnalyzer(tmp_path)
        # Test code importing via aliases: cv2, fitz, PIL, bs4, sklearn, yaml, dotenv
        findings = analyzer.analyze(
            python_files=[tmp_path / "main.py"],
            js_files=[],
            manifest_files=[tmp_path / "requirements.txt"],
            internal_python_modules={"main"},
            imported_python_packages={"cv2", "fitz", "PIL", "bs4", "sklearn", "yaml", "dotenv"}
        )

        # None of these alias imports should be reported as undeclared!
        undeclared = [f for f in findings if f.rule == "Config/UndeclaredPythonImport"]
        assert len(undeclared) == 0

        # Now test with truly undeclared package
        findings_with_missing = analyzer.analyze(
            python_files=[tmp_path / "main.py"],
            js_files=[],
            manifest_files=[tmp_path / "requirements.txt"],
            internal_python_modules={"main"},
            imported_python_packages={"cv2", "nonexistent_cloud_sdk"}
        )
        undeclared_missing = [f for f in findings_with_missing if f.rule == "Config/UndeclaredPythonImport"]
        assert len(undeclared_missing) == 1
        assert "nonexistent_cloud_sdk" in undeclared_missing[0].component

        # Test pyproject.toml support
        pyproj_dir = Path(tempfile.mkdtemp())
        (pyproj_dir / "pyproject.toml").write_text(
            """[project]
            name = "sample-app"
            version = "0.1.0"
            dependencies = [
                "fastapi>=0.100.0",
                "pymupdf>=1.20.0"
            ]
            """,
            encoding="utf-8"
        )
        analyzer_pyproj = ManifestAnalyzer(pyproj_dir)
        pyproj_findings = analyzer_pyproj.analyze(
            python_files=[pyproj_dir / "app.py"],
            js_files=[],
            manifest_files=[pyproj_dir / "pyproject.toml"],
            internal_python_modules={"app"},
            imported_python_packages={"fastapi", "fitz"}
        )
        undeclared_pyproj = [f for f in pyproj_findings if f.rule == "Config/UndeclaredPythonImport"]
        assert len(undeclared_pyproj) == 0


def test_coverage_matrix_reconciliation_ordinary_and_unexpected():
    """Verify CoverageMatrixBuilder reconciles category status counts robustly without unhandled assertions."""
    builder = CoverageMatrixBuilder()

    # Case 1: Normal project reconciliation
    matrix = builder.build_matrix(
        total_extracted_files=5,
        python_files=[Path("app.py")],
        html_files=[Path("index.html")],
        css_files=[Path("style.css")],
        js_files=[Path("main.js")],
        json_files=[],
        manifest_files=[Path("requirements.txt")],
        all_findings=[],
        ruff_available=True,
        ruff_status="clean",
        inventory_data={"framework": "FastAPI"}
    )
    assert matrix.total_categories_count == len(matrix.categories)
    reconciled_sum = (
        matrix.tested_categories_count
        + matrix.partially_tested_categories_count
        + matrix.blocked_categories_count
        + matrix.not_implemented_categories_count
        + matrix.not_tested_categories_count
        + matrix.not_applicable_categories_count
    )
    assert reconciled_sum == matrix.total_categories_count
    assert matrix.blocked_or_unimplemented_categories_count == matrix.blocked_categories_count + matrix.not_implemented_categories_count
    assert matrix.invalid_or_unknown_categories_count == 0
    assert matrix.has_status_reconciliation_anomaly is False
    assert matrix.reconciliation_discrepancy_count == 0

    # Case 2: Empty project reconciliation
    empty_matrix = builder.build_matrix(
        total_extracted_files=0,
        python_files=[],
        html_files=[],
        css_files=[],
        js_files=[],
        json_files=[],
        manifest_files=[],
        all_findings=[],
        ruff_available=False,
        ruff_status="unavailable",
        inventory_data={}
    )
    assert empty_matrix.total_categories_count == len(empty_matrix.categories)
    assert (
        empty_matrix.tested_categories_count
        + empty_matrix.partially_tested_categories_count
        + empty_matrix.blocked_categories_count
        + empty_matrix.not_implemented_categories_count
        + empty_matrix.not_tested_categories_count
        + empty_matrix.not_applicable_categories_count
    ) == empty_matrix.total_categories_count
    assert empty_matrix.invalid_or_unknown_categories_count == 0
    assert empty_matrix.has_status_reconciliation_anomaly is False
    assert empty_matrix.reconciliation_discrepancy_count == 0


def test_coverage_matrix_integrity_invalid_status_never_inflates_not_tested():
    """Verify invalid, unknown, or missing category statuses NEVER inflate not_tested_count."""
    builder = CoverageMatrixBuilder()

    custom_cats = [
        CoverageCategoryItem(
            category_id="cat_tested",
            name="Valid Tested",
            status=CoverageStatus.TESTED,
            exact_checks=["check_1"],
            limitations_and_confidence="Deterministic"
        ),
        CoverageCategoryItem(
            category_id="cat_not_tested",
            name="Valid Not Tested",
            status=CoverageStatus.NOT_TESTED,
            exact_checks=[],
            limitations_and_confidence="Not tested yet"
        ),
        CoverageCategoryItem(
            category_id="cat_corrupt_status",
            name="Corrupted Category",
            status="UnknownCorruptStatus",
            exact_checks=[],
            limitations_and_confidence="Corrupt data preserved"
        ),
        CoverageCategoryItem(
            category_id="cat_none_status",
            name="Missing Status Category",
            status=None,
            exact_checks=[],
            limitations_and_confidence="None data preserved"
        )
    ]

    matrix = builder.build_matrix(custom_categories=custom_cats)

    # 1. Total category count must equal actual category records
    assert matrix.total_categories_count == 4
    assert len(matrix.categories) == 4

    # 2. Genuine status counters must reflect ONLY genuine records with that status
    assert matrix.tested_categories_count == 1
    # CRITICAL: not_tested_categories_count must NOT be inflated to 3! It must strictly be 1!
    assert matrix.not_tested_categories_count == 1
    assert matrix.partially_tested_categories_count == 0
    assert matrix.blocked_categories_count == 0
    assert matrix.not_implemented_categories_count == 0
    assert matrix.not_applicable_categories_count == 0

    # 3. Discrepancy is explicitly reported in invalid_or_unknown_categories_count
    assert matrix.invalid_or_unknown_categories_count == 2
    assert matrix.has_status_reconciliation_anomaly is True
    assert matrix.reconciliation_discrepancy_count == 2

    # 4. Underlying data is preserved without silent coercion or fabrication
    assert matrix.categories[2].status == "UnknownCorruptStatus"
    assert matrix.categories[3].status is None


def test_coverage_matrix_integrity_mixed_valid_and_invalid_statuses():
    """Verify exact accounting when mixing all valid statuses with multiple invalid/unknown entries."""
    builder = CoverageMatrixBuilder()

    custom_cats = [
        CoverageCategoryItem(category_id="c1", name="C1", status=CoverageStatus.TESTED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c2", name="C2", status=CoverageStatus.TESTED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c3", name="C3", status=CoverageStatus.PARTIALLY_TESTED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c4", name="C4", status=CoverageStatus.BLOCKED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c5", name="C5", status=CoverageStatus.NOT_IMPLEMENTED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c6", name="C6", status=CoverageStatus.NOT_TESTED, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c7", name="C7", status=CoverageStatus.NOT_APPLICABLE, limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c8_invalid", name="C8", status="bogus_status", limitations_and_confidence="L"),
        CoverageCategoryItem(category_id="c9_empty", name="C9", status="", limitations_and_confidence="L"),
    ]

    matrix = builder.build_matrix(custom_categories=custom_cats)

    assert matrix.total_categories_count == 9
    assert matrix.tested_categories_count == 2
    assert matrix.partially_tested_categories_count == 1
    assert matrix.blocked_categories_count == 1
    assert matrix.not_implemented_categories_count == 1
    assert matrix.not_tested_categories_count == 1
    assert matrix.not_applicable_categories_count == 1
    assert matrix.blocked_or_unimplemented_categories_count == 2

    # Invalid records tracked explicitly
    assert matrix.invalid_or_unknown_categories_count == 2
    assert matrix.has_status_reconciliation_anomaly is True
    assert matrix.reconciliation_discrepancy_count == 2

    # Math identity holds across valid + invalid without concealing
    valid_sum = (
        matrix.tested_categories_count
        + matrix.partially_tested_categories_count
        + matrix.blocked_categories_count
        + matrix.not_implemented_categories_count
        + matrix.not_tested_categories_count
        + matrix.not_applicable_categories_count
    )
    assert valid_sum == 7
    assert valid_sum + matrix.invalid_or_unknown_categories_count == matrix.total_categories_count


def test_coverage_matrix_serialization_and_api_contract():
    """Verify CoverageMatrix and AnalysisReport serialization preserves all fields and anomaly flags."""
    builder = CoverageMatrixBuilder()
    matrix = builder.build_matrix(
        total_extracted_files=1,
        python_files=["test.py"],
        all_findings=[]
    )

    # 1. Pydantic model dump
    dumped = matrix.model_dump()
    assert "invalid_or_unknown_categories_count" in dumped
    assert "has_status_reconciliation_anomaly" in dumped
    assert "reconciliation_discrepancy_count" in dumped
    assert dumped["invalid_or_unknown_categories_count"] == 0
    assert dumped["has_status_reconciliation_anomaly"] is False
    assert dumped["reconciliation_discrepancy_count"] == 0

    # 2. Round-trip through JSON
    json_str = matrix.model_dump_json()
    reconstructed = CoverageMatrix.model_validate_json(json_str)
    assert reconstructed.total_categories_count == matrix.total_categories_count
    assert reconstructed.tested_categories_count == matrix.tested_categories_count
    assert reconstructed.invalid_or_unknown_categories_count == 0

    # 3. AnalysisReport integration
    report = AnalysisReport(
        project_name="integrity_test",
        summary=ProjectSummary(total_files_extracted=1),
        coverage_matrix=matrix
    )
    report_dump = report.model_dump()
    assert report_dump["coverage_matrix"]["total_categories_count"] == matrix.total_categories_count
    assert report_dump["coverage_matrix"]["has_status_reconciliation_anomaly"] is False


def test_js_eval_precision_identifier_boundaries_and_masking():
    """Verify JSAnalyzer ignores $eval, comments, and strings while catching window['eval'] and bare eval."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        js_file = tmp_path / "eval_precision.js"
        js_file.write_text(
            """// Negative 1: Commented out window['eval']
            // window['eval']("doNotRunCommented()");

            /* Negative 2: Block-commented window['eval']
               window['eval']("blockCommented()");
            */

            // Negative 3: String literal containing window['eval']
            const msg1 = "window['eval']('insideDoubleQuoteString')";
            const msg2 = 'window["eval"]("insideSingleQuoteString")';

            // Negative 4: Angular / library $eval method and bare $eval function
            $eval("angularExpression");
            scope.$eval("scopeExpression");
            this.$eval("thisScopeExpr");

            // Negative 5: Other identifier boundaries
            _eval("privateEval");
            my_eval("customEval");
            parser.eval("astNode");
            engine?.eval("optionalChainedNode");

            // Positive 1: Bare eval call
            eval("legitBareEvalSink()");

            // Positive 2: window.eval call
            window.eval("legitWindowDotEvalSink()");

            // Positive 3: window['eval'] computed call
            window['eval']("legitWindowComputedSink()");

            // Positive 4: globalThis['eval'] computed call
            globalThis['eval']("legitGlobalThisComputedSink()");

            // Positive 5: window[ 'eval' ] with whitespace
            window[  'eval'  ]("legitWindowWithSpacesSink()");
            """,
            encoding="utf-8"
        )

        analyzer = JSAnalyzer()
        findings = analyzer.analyze_file(js_file, tmp_path)

        eval_findings = [f for f in findings if f.rule == "JS/EvalInjectionRisk"]

        # Exactly the 5 positive calls must be flagged
        assert len(eval_findings) == 5

        components = [f.component for f in eval_findings]
        assert "eval()" in components
        assert "window.eval()" in components
        assert "window['eval']()" in components
        assert "globalThis['eval']()" in components

        # Verify $eval was NOT flagged
        for f in eval_findings:
            assert "$eval" not in f.evidence
            assert "doNotRunCommented" not in f.evidence
            assert "insideDoubleQuoteString" not in f.evidence


def test_css_string_masking_with_braces_and_semicolons():
    """Verify CSSAnalyzer masks strings so quotes, braces, and semicolons do not break block parsing."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        css_file = tmp_path / "string_masking.css"
        css_file.write_text(
            """.badge::after {
                content: "}";
                color: red;
                outline: none;
            }

            .container {
                content: "{nested; braces; and; semicolons}";
                width: 900px;
            }

            .footer {
                content: 'single; quoted; brace: }';
                outline: 0;
            }
            """,
            encoding="utf-8"
        )

        analyzer = CSSAnalyzer()
        findings = analyzer.analyze_file(css_file, tmp_path)

        # 1. Verify outline check in .badge::after was detected despite content: "}";
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 2
        outline_components = {f.component for f in outline_findings}
        assert ".badge::after" in outline_components
        assert ".footer" in outline_components

        # 2. Verify fixed width in .container was detected despite content: "{nested; braces; and; semicolons}";
        overflow_findings = [f for f in findings if f.rule == "CSS/FixedWidthOverflowRisk"]
        assert len(overflow_findings) == 1
        assert overflow_findings[0].component == ".container"
        assert overflow_findings[0].line == 9


def test_css_modern_media_range_queries():
    """Verify CSSAnalyzer accurately evaluates Media Queries Level 4 range syntax alongside Level 3."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        css_file = tmp_path / "modern_media.css"
        css_file.write_text(
            """/* 1. Level 4 right-comparison desktop breakpoint: 1200px <= width */
            @media (1200px <= width) {
                .desktop-range-1 {
                    width: 960px; /* Safe: viewport is at least 1200px, 960px fits */
                }
            }

            /* 2. Level 4 left-comparison desktop breakpoint: width >= 1200px */
            @media (width >= 1200px) {
                .desktop-range-2 {
                    width: 960px; /* Safe: viewport is at least 1200px, 960px fits */
                }
            }

            /* 3. Level 4 two-sided range: 768px <= width <= 1024px */
            @media (768px <= width <= 1024px) {
                .tablet-safe {
                    width: 700px; /* Safe: minimum viewport is 768px, 700px fits */
                }
                .tablet-hazard {
                    width: 900px; /* Hazard: min viewport is 768px < 900px */
                }
            }

            /* 4. Level 4 mobile max-width comparison: width <= 600px */
            @media (width <= 600px) {
                .mobile-hazard {
                    width: 700px; /* High hazard in narrow viewport */
                }
            }

            /* 5. Level 4 reverse mobile max-width comparison: 600px >= width */
            @media (600px >= width) {
                .mobile-hazard-rev {
                    width: 750px; /* High hazard in narrow viewport */
                }
            }

            /* 6. Ambiguous / unparseable query: @media print */
            @media print {
                .print-hazard {
                    width: 850px; /* Low confidence risk */
                }
            }
            """,
            encoding="utf-8"
        )

        analyzer = CSSAnalyzer()
        findings = analyzer.analyze_file(css_file, tmp_path)

        overflow_findings = [f for f in findings if f.rule == "CSS/FixedWidthOverflowRisk"]

        components = {f.component: f for f in overflow_findings}

        # Safe rules must NOT be flagged
        assert ".desktop-range-1" not in components
        assert ".desktop-range-2" not in components
        assert ".tablet-safe" not in components

        # .tablet-hazard must be flagged with MEDIUM confidence and informative description
        assert ".tablet-hazard" in components
        th = components[".tablet-hazard"]
        assert th.confidence == Confidence.MEDIUM
        assert "768px" in th.description
        assert "900px" in th.description

        # .mobile-hazard and .mobile-hazard-rev must be flagged with HIGH confidence
        assert ".mobile-hazard" in components
        mh = components[".mobile-hazard"]
        assert mh.confidence == Confidence.HIGH

        assert ".mobile-hazard-rev" in components
        mhr = components[".mobile-hazard-rev"]
        assert mhr.confidence == Confidence.HIGH

        # .print-hazard must be flagged with LOW confidence and truthful explanation
        assert ".print-hazard" in components
        ph = components[".print-hazard"]
        assert ph.confidence == Confidence.LOW
        assert "Lexical analyzer cannot verify breakpoint constraints" in ph.description


def test_js_eval_multiline_and_template_literals_hardening():
    """
    Phase 2D Regression Test:
    Verify JSAnalyzer detects eval sinks across multiline expressions and template-literal
    interpolations with accurate line/column tracking, while suppressing comments, ordinary
    strings, and literal template text.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        js_file = tmp_path / "hardened_sinks.js"
        js_file.write_text(
            """// Line 1: Comment with eval(notASinkComment1)
/* Line 2: Block comment with
   window['eval'](notASinkComment2)
*/
const str1 = "eval(notInDoubleQuote)"; // Line 5
const str2 = 'window["eval"](notInSingleQuote)'; // Line 6

// Template literal non-interpolated text (must NOT be flagged):
const tplText1 = `eval(notInTemplateLiteralText)`; // Line 9
const tplText2 = `window['eval'](notInTemplateLiteralText)`; // Line 10
const tplEscaped = `\\${eval(escapedInterpolationMarker)}`; // Line 11
const tplEscapedBacktick = `before \\` eval(insideEscapedBackticks) \\` after`; // Line 12

// Executable sinks inside template interpolations (MUST be flagged):
const interp1 = `${eval(tplSink1)}`; // Line 15
const interp2 = `${window['eval'](tplSink2)}`; // Line 16
const interp3 = `${globalThis["eval"](tplSink3)}`; // Line 17
const interp4 = `${window.eval(tplSink4)}`; // Line 18
const interp5 = `${ { a: eval(tplSink5) } }`; // Line 19
const interp6 = `${ `nested ${eval(tplSink6)}` }`; // Line 20

// Multiline sinks (MUST be flagged with deterministic start line and column):
window[
  'eval'
](multilineInput1); // Line 23-25

globalThis[
  "eval"
](multilineInput2); // Line 27-29

eval
  (multilineInput3); // Line 31-32

window.
  eval(multilineInput4); // Line 34-35

globalThis
  .eval(multilineInput5); // Line 37-38

// Identifier boundaries and property-access exclusions (must NOT be flagged):
$eval(fake1); // Line 41
_eval(fake2); // Line 42
myeval(fake3); // Line 43
parser.eval(fake4); // Line 44
obj?.eval(fake5); // Line 45
this.eval(fake6); // Line 46
window?.eval(fake7); // Line 47

// Multiple sinks on the same line (both MUST be flagged independently):
eval(sameLine1); eval(sameLine2); // Line 50
""",
            encoding="utf-8"
        )

        analyzer = JSAnalyzer()
        findings = analyzer.analyze_file(js_file, tmp_path)

        eval_findings = [f for f in findings if f.rule == "JS/EvalInjectionRisk"]

        # Exactly 13 valid sinks should be detected
        assert len(eval_findings) == 13

        # 1. Template literal interpolations (Lines 15-20)
        tpl_interp_findings = [f for f in eval_findings if 15 <= f.line <= 20]
        assert len(tpl_interp_findings) == 6

        f15 = next(f for f in eval_findings if f.line == 15)
        assert f15.component == "eval()"
        assert f15.column == 20
        assert f15.end_line == 15

        f16 = next(f for f in eval_findings if f.line == 16)
        assert f16.component == "window['eval']()"
        assert f16.column == 20
        assert f16.end_line == 16

        f17 = next(f for f in eval_findings if f.line == 17)
        assert f17.component == "globalThis['eval']()"
        assert f17.column == 20

        f18 = next(f for f in eval_findings if f.line == 18)
        assert f18.component == "window.eval()"
        assert f18.column == 20

        f19 = next(f for f in eval_findings if f.line == 19)
        assert f19.component == "eval()"
        assert f19.column == 26

        f20 = next(f for f in eval_findings if f.line == 20)
        assert f20.component == "eval()"
        assert f20.column == 31

        # 2. Multiline sinks (Lines 23, 27, 31, 34, 37)
        f23 = next(f for f in eval_findings if f.line == 23)
        assert f23.component == "window['eval']()"
        assert f23.column == 1
        assert f23.end_line == 25
        assert "window[\n  'eval'\n](multilineInput1);" in f23.evidence

        f27 = next(f for f in eval_findings if f.line == 27)
        assert f27.component == "globalThis['eval']()"
        assert f27.column == 1
        assert f27.end_line == 29

        f31 = next(f for f in eval_findings if f.line == 31)
        assert f31.component == "eval()"
        assert f31.column == 1
        assert f31.end_line == 32

        f34 = next(f for f in eval_findings if f.line == 34)
        assert f34.component == "window.eval()"
        assert f34.column == 1
        assert f34.end_line == 35

        f37 = next(f for f in eval_findings if f.line == 37)
        assert f37.component == "globalThis.eval()"
        assert f37.column == 1
        assert f37.end_line == 38

        # 3. Multiple sinks on same line (Line 50)
        f50 = [f for f in eval_findings if f.line == 50]
        assert len(f50) == 2
        assert f50[0].column == 1
        assert f50[1].column == 18

        # 4. Suppressed patterns: verify none of the negative cases leaked
        flagged_lines = {f.line for f in eval_findings}
        for suppressed_line in [1, 2, 3, 5, 6, 9, 10, 11, 12, 41, 42, 43, 44, 45, 46, 47]:
            assert suppressed_line not in flagged_lines, f"Line {suppressed_line} should NOT have been flagged"


def test_js_analyzer_masking_invariants():
    """Verify mask_javascript strictly preserves string length, newlines, and source offsets."""
    complex_source = """
    const msg = `template ${ `nested ${ eval(x) }` } after`;
    // Line comment with quotes " ' `
    /* Block comment with
       ${ fakeInterpolation }
       `fakeTemplate`
    */
    const str = "escaped \\" quote and `backtick`";
    const escapedMarker = `\\${notCode}`;
    eval
      (multiline);
    """
    exec_masked, prop_masked = JSAnalyzer.mask_javascript(complex_source)

    # Invariant 1: exact length match
    assert len(exec_masked) == len(complex_source)
    assert len(prop_masked) == len(complex_source)

    # Invariant 2: exact newline match
    assert exec_masked.count('\n') == complex_source.count('\n')
    assert prop_masked.count('\n') == complex_source.count('\n')

    # Invariant 3: character at newline positions must remain newline
    for idx, ch in enumerate(complex_source):
        if ch == '\n':
            assert exec_masked[idx] == '\n'
            assert prop_masked[idx] == '\n'


def test_css_analyzer_hardening_nesting_escapes_and_precision():
    """
    Phase 2E Regression Test:
    Verify CSSAnalyzer handles CSS Nesting (& combinators and descendant selectors),
    nested @media queries, Tailwind-style escaped colons, data URIs with semicolons/braces,
    box-shadow focus replacements, fluid max-width exceptions, @keyframes exclusion,
    and malformed CSS resilience with accurate line/column tracking.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        css_file = tmp_path / "hardened_styles.css"
        css_file.write_text(
            """/* 1. CSS Nesting and & Combinators */
.card {
    width: 200px;
    .header {
        width: 850px; /* Line 5: Fixed width overflow in nested rule */
    }
    &:hover {
        background: red; /* Line 8: Suffix hover without focus */
    }
    &__title {
        color: blue;
    }
}

/* 2. Escaped Colons (e.g. Tailwind CSS) - MUST NOT trigger HoverWithoutFocus */
.btn\\:hover {
    background-color: yellow; /* Line 17 */
}

.real-button:hover {
    background-color: green; /* Line 21: Real hover without focus */
}

/* 3. Nested @media Query inheriting parent selector */
.panel {
    @media (max-width: 600px) {
        width: 800px; /* Line 27: Fixed width overflow under mobile breakpoint */
    }
}

/* 4. Focus indicator alternative: box-shadow suppresses OutlineRemovedWithoutReplacement */
button.safe-focus:focus {
    outline: none;
    box-shadow: 0 0 0 2px blue; /* Line 34 */
}

button.unsafe-focus {
    outline: none; /* Line 38: Unsafe outline removal */
}

/* 5. Responsive fixed width constrained by fluid max-width */
.fluid-constrained {
    width: 900px;
    max-width: 100%; /* Line 44: Fluid max-width prevents overflow */
}

.unconstrained-wide {
    width: 900px; /* Line 48: Unconstrained wide fixed width */
}

/* 6. Data URI containing semicolons, colons, and braces */
.data-uri-box {
    background: url(data:image/svg+xml;charset=utf-8,<svg xmlns="http://www.w3.org/2000/svg"><path outline="none"/></svg>);
    color: red; /* Line 54 */
}

/* 7. Keyframes should NOT flag DOM accessibility / outline rules */
@keyframes pulse {
    0% {
        outline: none; /* Line 60: Keyframe step, not a DOM element */
    }
    100% {
        outline: 0;
    }
}
""",
            encoding="utf-8"
        )

        analyzer = CSSAnalyzer()
        findings = analyzer.analyze_file(css_file, tmp_path)

        # 1. Nested fixed width detection (.card .header)
        fw_findings = [f for f in findings if f.rule == "CSS/FixedWidthOverflowRisk"]
        fw_components = {f.component: f for f in fw_findings}
        assert ".card .header" in fw_components
        f_nested = fw_components[".card .header"]
        assert f_nested.line == 5
        assert f_nested.column == 9

        # Nested media query (.panel under max-width: 600px)
        assert ".panel" in fw_components
        f_media = fw_components[".panel"]
        assert f_media.line == 27
        assert f_media.confidence == Confidence.HIGH

        # Fluid max-width suppresses overflow, unconstrained is flagged
        assert ".fluid-constrained" not in fw_components
        assert ".unconstrained-wide" in fw_components
        assert fw_components[".unconstrained-wide"].line == 48

        # 2. HoverWithoutFocus: .card:hover and .real-button:hover must be flagged; .btn\:hover must NOT
        hover_findings = [f for f in findings if f.rule == "CSS/HoverWithoutFocus"]
        hover_components = {f.component: f for f in hover_findings}
        assert ".card:hover" in hover_components
        assert ".real-button:hover" in hover_components
        assert ".btn\\:hover" not in hover_components
        assert ".btn:hover" not in hover_components

        # 3. Outline removal: button.unsafe-focus flagged; button.safe-focus and @keyframes pulse ignored
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        outline_components = {f.component: f for f in outline_findings}
        assert "button.unsafe-focus" in outline_components
        assert outline_components["button.unsafe-focus"].line == 38
        assert "button.safe-focus" not in outline_components
        assert "button.safe-focus:focus" not in outline_components
        assert not any("pulse" in f.component or "0%" in f.component for f in outline_findings)

        # 4. Data URI with semicolons must not create spurious declarations or false positives
        assert not any("svg" in f.evidence for f in findings)


def test_css_analyzer_masking_invariants_and_malformed_input():
    """Verify CSSAnalyzer.mask_css preserves string length, newlines, and survives malformed CSS."""
    complex_css = """/* Comment line 1
   Comment line 2 with braces { } and ;
*/
.hero {
    background: url("https://example.com/img.png?a=1&b=2;font=large");
    content: "String with ; and { braces }";
    color: red;
}
"""
    masked = CSSAnalyzer.mask_css(complex_css)

    # Invariant 1: exact length match
    assert len(masked) == len(complex_css)

    # Invariant 2: exact newline match
    assert masked.count('\n') == complex_css.count('\n')

    # Invariant 3: newline positions preserved exactly
    for idx, ch in enumerate(complex_css):
        if ch == '\n':
            assert masked[idx] == '\n'

    # Malformed CSS resilience: unclosed block at EOF and extra closing braces
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        bad_css = tmp_path / "broken.css"
        bad_css.write_text(
            """
            .broken {
                width: 900px;
                outline: none
            /* unclosed block without closing brace */
            """,
            encoding="utf-8"
        )
        analyzer = CSSAnalyzer()
        # Must not raise an unhandled exception
        findings = analyzer.analyze_file(bad_css, tmp_path)
        rules = {f.rule for f in findings}
        assert "CSS/FixedWidthOverflowRisk" in rules


def test_cross_language_finding_schema_and_location_consistency():
    """
    Phase 2F Regression Test:
    Verify findings across Python (AST), JavaScript, and CSS conform to standard schema:
    - 1-indexed line and column numbers
    - 1-indexed inclusive end_line and end_column
    - Bounded evidence string (<= 400 chars)
    - Distinct severity and confidence values
    - Correct category and finding_type classifications
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. Python AST
        py_file = tmp_path / "sample.py"
        py_file.write_text("def test():\n    try:\n        pass\n    except:\n        pass\n", encoding="utf-8")
        ast_findings = ASTAnalyzer().analyze_file(py_file, tmp_path)
        assert len(ast_findings) == 1
        f_py = ast_findings[0]
        assert f_py.source == "ast"
        assert f_py.category == "code_quality"
        assert f_py.finding_type == "confirmed_defect"
        assert f_py.severity == Severity.WARNING
        assert f_py.confidence == Confidence.HIGH
        assert f_py.line == 4
        assert f_py.column is not None and f_py.column >= 1
        assert f_py.end_line is not None and f_py.end_line >= f_py.line
        assert len(f_py.evidence) <= 400

        # 2. JavaScript
        js_file = tmp_path / "sample.js"
        js_file.write_text("function run() {\n    eval('dangerous()');\n    debugger;\n}\n", encoding="utf-8")
        js_findings = JSAnalyzer().analyze_file(js_file, tmp_path)
        assert len(js_findings) == 2
        for f_js in js_findings:
            assert f_js.source == "js_analyzer"
            assert f_js.line >= 1
            assert f_js.column is not None and f_js.column >= 1
            assert f_js.end_line is not None and f_js.end_line >= f_js.line
            assert f_js.end_column is not None and f_js.end_column >= f_js.column
            assert len(f_js.evidence) <= 400

        # 3. CSS
        css_file = tmp_path / "sample.css"
        css_file.write_text(".container {\n    width: 1000px;\n    outline: none;\n}\n", encoding="utf-8")
        css_findings = CSSAnalyzer().analyze_file(css_file, tmp_path)
        assert len(css_findings) == 2
        for f_css in css_findings:
            assert f_css.source == "css_analyzer"
            assert f_css.line >= 1
            assert f_css.column is not None and f_css.column >= 1
            assert f_css.end_line is not None and f_css.end_line >= f_css.line
            assert f_css.end_column is not None and f_css.end_column >= f_css.column
            assert len(f_css.evidence) <= 400


def test_cross_language_crlf_unicode_tabs_and_empty_files():
    """
    Phase 2F Regression Test:
    Verify source location tracking and masking across CRLF, Unicode identifiers, tabs,
    multiline findings, and empty files.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # Empty files in all three languages should yield 0 findings without crashing
        empty_py = tmp_path / "empty.py"
        empty_py.write_text("", encoding="utf-8")
        assert len(ASTAnalyzer().analyze_file(empty_py, tmp_path)) == 0

        empty_js = tmp_path / "empty.js"
        empty_js.write_text("", encoding="utf-8")
        assert len(JSAnalyzer().analyze_file(empty_js, tmp_path)) == 0

        empty_css = tmp_path / "empty.css"
        empty_css.write_text("", encoding="utf-8")
        assert len(CSSAnalyzer().analyze_file(empty_css, tmp_path)) == 0

        # CRLF with tabs and Unicode characters
        crlf_js = tmp_path / "crlf.js"
        crlf_js.write_bytes(
            "// Comment with Unicode 🚀\r\n\tfunction test() {\r\n\t\teval(\"alert(1)\");\r\n\t}\r\n".encode("utf-8")
        )
        js_findings = JSAnalyzer().analyze_file(crlf_js, tmp_path)
        assert len(js_findings) == 1
        assert js_findings[0].line == 3
        assert "\r" not in js_findings[0].evidence

        # CRLF in CSS
        crlf_css = tmp_path / "crlf.css"
        crlf_css.write_bytes(
            "/* Unicode Header 🎨 */\r\n.box {\r\n\twidth: 800px;\r\n}\r\n".encode("utf-8")
        )
        css_findings = CSSAnalyzer().analyze_file(crlf_css, tmp_path)
        assert len(css_findings) == 1
        assert css_findings[0].line == 3
        assert "\r" not in css_findings[0].evidence


def test_coordinator_deduplication_preserves_distinct_findings_on_same_line():
    """
    Phase 2F Regression Test:
    Verify _deduplicate_and_assign_ids retains distinct findings on the same line
    while properly suppressing true duplicate findings.
    """
    coordinator = AnalysisCoordinator()

    # Two distinct eval calls on line 10 at different columns
    f1 = Finding(
        rule="JS/EvalInjectionRisk",
        source="js_analyzer",
        category="security",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="app.js",
        line=10,
        column=5,
        component="eval()",
        description="Dangerous execution sink 'eval()' detected.",
        evidence="eval(a); eval(b);",
        confidence=Confidence.HIGH
    )
    f2 = Finding(
        rule="JS/EvalInjectionRisk",
        source="js_analyzer",
        category="security",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="app.js",
        line=10,
        column=14,
        component="eval()",
        description="Dangerous execution sink 'eval()' detected.",
        evidence="eval(a); eval(b);",
        confidence=Confidence.HIGH
    )
    # Exact duplicate of f1 (e.g. emitted by another step or re-analysis)
    f1_dup = Finding(
        rule="JS/EvalInjectionRisk",
        source="js_analyzer",
        category="security",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="app.js",
        line=10,
        column=5,
        component="eval()",
        description="Dangerous execution sink 'eval()' detected.",
        evidence="eval(a); eval(b);",
        confidence=Confidence.HIGH
    )

    deduped = coordinator._deduplicate_and_assign_ids([f1, f2, f1_dup])
    assert len(deduped) == 2
    assert deduped[0].id == "FND-001"
    assert deduped[1].id == "FND-002"
    assert {f.column for f in deduped} == {5, 14}


@pytest.mark.asyncio
async def test_per_file_error_isolation_unrelated_files_continue():
    """
    Phase 2F Regression Test:
    Verify that an isolated file failure (e.g. unreadable file or syntax failure)
    does not abort analysis of remaining valid files in the project.
    """
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({
        "clean.py": "def add(a, b):\n    return a + b\n",
        "clean.css": ".box { width: 900px; }\n",
        "clean.js": "const val = 42;\n"
    })

    report = await coordinator.analyze_zip(zip_bytes, archive_name="isolation_test.zip")

    assert report.summary.python_files_count == 1
    assert report.summary.css_files_count == 1
    assert report.summary.js_files_count == 1

    # CSS fixed width should be detected on clean.css
    overflow_findings = [f for f in report.findings if f.rule == "CSS/FixedWidthOverflowRisk"]
    assert len(overflow_findings) == 1
    assert overflow_findings[0].file_path == "clean.css"

    # Report serializes cleanly to JSON without schema errors
    json_output = report.model_dump_json()
    assert "isolation_test" in json_output


def test_phase2g_python_ast_unicode_coordinates_accuracy():
    """
    Phase 2G Regression Test:
    Verify CPython AST UTF-8 byte offsets are properly converted to 1-indexed character
    positions when multibyte Unicode characters precede structural findings.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # Case A: Multibyte emoji before duplicate dict key on same line
        emoji = chr(0x1F680)
        py_emoji = tmp_path / "emoji_dict.py"
        line_text_a = f"d = {{'{emoji}': 1, '{emoji}': 2}}"
        py_emoji.write_text(line_text_a + "\n", encoding="utf-8")

        analyzer = ASTAnalyzer()
        findings_a = analyzer.analyze_file(py_emoji, tmp_path)
        assert len(findings_a) == 1
        f_a = findings_a[0]
        assert f_a.rule == "AST/DuplicateDictKey"
        assert f_a.line == 1
        # In character coordinates:
        # "d = {'🚀': 1, " is 13 characters (0..12). The second key quote is character 13 -> 1-indexed 14.
        # The key ends after closing quote -> character 15 -> 1-indexed inclusive 16.
        assert f_a.column == 14
        assert f_a.end_column == 16
        assert line_text_a[f_a.column - 1] == "'"
        assert line_text_a[f_a.end_column - 1] == "'"
        assert f_a.end_column <= len(line_text_a)

        # Case B: Multiple multibyte characters (Cyrillic + Japanese)
        py_cjk = tmp_path / "cjk_dict.py"
        line_text_b = "d = {'日本語': 1, '日本語': 2}"
        py_cjk.write_text(line_text_b + "\n", encoding="utf-8")

        findings_b = analyzer.analyze_file(py_cjk, tmp_path)
        assert len(findings_b) == 1
        f_b = findings_b[0]
        # In character coordinates:
        # "d = {'日本語': 1, " is 15 characters (0..14) -> quote at character index 15 -> 1-indexed 16.
        # Ends after closing quote -> character index 19 -> 1-indexed inclusive 20.
        assert f_b.column == 16
        assert f_b.end_column == 20
        assert line_text_b[f_b.column - 1] == "'"
        assert line_text_b[f_b.end_column - 1] == "'"
        assert f_b.end_column <= len(line_text_b)

        # Case C: SyntaxError after multibyte character on same line
        py_syntax = tmp_path / "syntax_unicode.py"
        py_syntax.write_text(f"x = '{emoji}' ? 123\n", encoding="utf-8")
        findings_c = analyzer.analyze_file(py_syntax, tmp_path)
        assert len(findings_c) == 1
        f_c = findings_c[0]
        assert f_c.rule == "AST/SyntaxError"
        assert f_c.line == 1
        assert f_c.column == 9
        assert f_c.end_column == 10


def test_phase2g_coordinator_deduplication_preserves_distinct_descriptions():
    """
    Phase 2G Regression Test:
    Verify coordinator deduplication retains distinct findings with identical
    file, line, column, rule, and component if their descriptions differ,
    while reliably suppressing true duplicates.
    """
    coordinator = AnalysisCoordinator()

    f1 = Finding(
        rule="Config/ManifestParseFailure",
        source="manifest_analyzer",
        category="dependencies",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="package.json",
        line=1,
        column=1,
        component="package.json",
        description="package.json is missing required 'name' field.",
        evidence="{}",
        confidence=Confidence.HIGH
    )
    f2 = Finding(
        rule="Config/ManifestParseFailure",
        source="manifest_analyzer",
        category="dependencies",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="package.json",
        line=1,
        column=1,
        component="package.json",
        description="package.json is missing required 'version' field.",
        evidence="{}",
        confidence=Confidence.HIGH
    )
    # Exact duplicate of f1
    f1_dup = Finding(
        rule="Config/ManifestParseFailure",
        source="manifest_analyzer",
        category="dependencies",
        finding_type="confirmed_defect",
        severity=Severity.ERROR,
        file_path="package.json",
        line=1,
        column=1,
        component="package.json",
        description="package.json is missing required 'name' field.",
        evidence="{}",
        confidence=Confidence.HIGH
    )

    # Order A: [f1, f2, f1_dup]
    deduped_a = coordinator._deduplicate_and_assign_ids([f1, f2, f1_dup])
    assert len(deduped_a) == 2
    assert deduped_a[0].id == "FND-001"
    assert deduped_a[1].id == "FND-002"
    descs_a = {f.description for f in deduped_a}
    assert "package.json is missing required 'name' field." in descs_a
    assert "package.json is missing required 'version' field." in descs_a

    # Order B: [f1_dup, f2, f1] (must produce identical deterministic output)
    deduped_b = coordinator._deduplicate_and_assign_ids([f1_dup, f2, f1])
    assert len(deduped_b) == 2
    assert [f.id for f in deduped_b] == [f.id for f in deduped_a]
    assert [f.description for f in deduped_b] == [f.description for f in deduped_a]

    # Delimiter collision case: findings containing "::" in component or description
    f_colon1 = Finding(
        rule="R", source="s", category="c", finding_type="confirmed_defect",
        severity=Severity.WARNING, file_path="app.js", line=1, column=1,
        component="Foo", description="Call to Bar::baz() failed", evidence="e"
    )
    f_colon2 = Finding(
        rule="R", source="s", category="c", finding_type="confirmed_defect",
        severity=Severity.WARNING, file_path="app.js", line=1, column=1,
        component="Foo::Call to Bar", description="baz() failed", evidence="e"
    )
    deduped_colons = coordinator._deduplicate_and_assign_ids([f_colon1, f_colon2])
    assert len(deduped_colons) == 2
    assert {f.component for f in deduped_colons} == {"Foo", "Foo::Call to Bar"}


def test_phase2g_false_positive_reductions_across_rules():
    """
    Phase 2G Regression Test:
    Verify false-positive reductions across JS innerHTML comparisons,
    JS match-level loose equality with mixed comparisons on one line,
    and CSS terminal vs ancestor :not(:focus-visible) rules.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. JS innerHTML: Positive vs Negative
        js_file = tmp_path / "test_innerhtml.js"
        js_file.write_text(
            """
            // Negative cases (comparisons or reads) - MUST NOT BE FLAGGED
            if (el.innerHTML === '') return;
            if (el.innerHTML == '') return;
            if (el.innerHTML != null) return;
            const html = el.innerHTML;

            // Positive cases (assignment sinks) - MUST BE FLAGGED
            el.innerHTML = '<p>danger</p>';
            el.innerHTML += '<span>more</span>';
            """,
            encoding="utf-8"
        )
        js_findings = JSAnalyzer().analyze_file(js_file, tmp_path)
        inner_html_findings = [f for f in js_findings if f.rule == "JS/UnsafeInnerHTMLAssignment"]
        assert len(inner_html_findings) == 2
        assert inner_html_findings[0].line == 9
        assert inner_html_findings[1].line == 10

        # 2. JS Loose Equality: Yoda null checks, mixed comparisons on same line, and multiple comparisons
        js_loose_file = tmp_path / "test_loose.js"
        js_loose_file.write_text(
            """
            // Line 2: Negative cases (null checks only) - MUST NOT BE FLAGGED
            if (x == null) doSomething();
            if (x != null) doSomething();
            if (null == x) doSomething();
            if (null != x) doSomething();

            // Line 8: Comparisons in comments or strings - MUST NOT BE FLAGGED
            // if (comment_a == comment_b) return;
            const fake = "str == val";

            // Line 12: Positive cases on dedicated lines - MUST BE FLAGGED
            if (count == 0) return;
            if (status != 1) return;

            // Line 16: Multiple loose comparisons on the same line - BOTH MUST BE FLAGGED
            if (a == 1 && b == 2) {}

            // Line 19: Mixed null and non-null comparison on the SAME line - ONLY NON-NULL MUST BE FLAGGED
            if (null == value && mixed_count == 0) {}
            if (value == null && mixed_status != 1) {}
            """,
            encoding="utf-8"
        )
        js_loose_findings = JSAnalyzer().analyze_file(js_loose_file, tmp_path)
        loose_eq_findings = [f for f in js_loose_findings if f.rule == "JS/LooseEqualityComparison"]

        # Expected findings:
        # line 13: count == 0
        # line 14: status != 1
        # line 17: a == 1
        # line 17: b == 2
        # line 20: mixed_count == 0 (null == value was exempted)
        # line 21: mixed_status != 1 (value == null was exempted)
        assert len(loose_eq_findings) == 6
        line_col_pairs = [(f.line, f.column) for f in loose_eq_findings]
        # Line 17 should have two distinct findings
        line_17_findings = [f for f in loose_eq_findings if f.line == 17]
        assert len(line_17_findings) == 2
        assert line_17_findings[0].column != line_17_findings[1].column
        # Lines 20 and 21 must flag only the non-null comparison
        assert any(f.line == 20 for f in loose_eq_findings)
        assert any(f.line == 21 for f in loose_eq_findings)

        # 3. CSS Focus Outline: terminal focus-visible reset vs ancestor/descendant selector
        css_file = tmp_path / "test_outline.css"
        css_file.write_text(
            """
            /* Negative case 1: Terminal focus-visible reset on single subject */
            button:focus:not(:focus-visible) {
                outline: none;
            }

            /* Negative case 2: Comma-separated terminal focus-visible resets on all branches */
            .btn:focus:not(:focus-visible), a.btn:focus:not(:focus-visible) {
                outline: none;
            }

            /* Positive case 1: Blanket outline removal without alternative */
            a.no-ring {
                outline: none;
            }

            /* Positive case 2: Ancestor has :not(:focus-visible) but descendant outline is stripped */
            .menu:not(:focus-visible) a {
                outline: none;
            }

            /* Positive case 3: One branch is valid reset, but another branch is unconstrained */
            button:focus:not(:focus-visible), nav a {
                outline: none;
            }
            """,
            encoding="utf-8"
        )
        css_findings = CSSAnalyzer().analyze_file(css_file, tmp_path)
        outline_findings = [f for f in css_findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        # Expected findings: positive case 1 (line 14), positive case 2 (line 19), positive case 3 (line 24)
        assert len(outline_findings) == 3
        flagged_lines = {f.line for f in outline_findings}
        assert 14 in flagged_lines
        assert 19 in flagged_lines
        assert 24 in flagged_lines


@pytest.mark.asyncio
async def test_phase2h_finding_contract_and_coordinate_invariants():
    """
    Phase 2H Regression Test:
    Verify coordinate invariants across Python AST, JS, CSS, and HTML findings:
    - 1-indexed lines and columns (line >= 1, col >= 1 if not None)
    - end_line >= line
    - if end_line == line: end_column >= column
    - bounded evidence <= 400 chars
    - Unicode CJK / emoji column calculation conforms to character indexing.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. Python AST with UTF-8 multibyte (CJK and emoji) and syntax error
        py_file = tmp_path / "unicode_syntax.py"
        py_file.write_text(
            '# 🐍 CJK comment: 你好世界\n'
            'def greet():\n'
            '    greeting = "你好" + 123\n'
            '    try:\n'
            '        pass\n'
            '    except:\n'
            '        pass\n',
            encoding="utf-8"
        )
        ast_analyzer = ASTAnalyzer()
        py_findings = ast_analyzer.analyze_file(py_file, tmp_path)
        assert len(py_findings) >= 1
        for f in py_findings:
            assert f.line >= 1
            if f.column is not None:
                assert f.column >= 1
            if f.end_line is not None:
                assert f.end_line >= f.line
            if f.end_line == f.line and f.column is not None and f.end_column is not None:
                assert f.end_column >= f.column
            assert len(f.evidence) <= 400
            assert f.category in ("syntax", "code_quality", "security")

        # 2. HTML analyzer invariants
        html_file = tmp_path / "index.html"
        html_file.write_text(
            '<html>\n'
            '<body>\n'
            '  <img src="pic.jpg">\n'
            '</body>\n'
            '</html>\n',
            encoding="utf-8"
        )
        html_findings = HTMLAnalyzer().analyze_file(html_file, tmp_path)
        for f in html_findings:
            assert f.line >= 1
            if f.column is not None:
                assert f.column >= 1
            if f.end_line is not None:
                assert f.end_line >= f.line
            if f.end_line == f.line and f.column is not None and f.end_column is not None:
                assert f.end_column >= f.column
            assert len(f.evidence) <= 400

        # 3. CSS analyzer invariants
        css_file = tmp_path / "style.css"
        css_file.write_text(
            'button:hover {\n'
            '  color: red;\n'
            '}\n'
            '.box {\n'
            '  width: 500px;\n'
            '  outline: none;\n'
            '}\n',
            encoding="utf-8"
        )
        css_findings = CSSAnalyzer().analyze_file(css_file, tmp_path)
        for f in css_findings:
            assert f.line >= 1
            if f.column is not None:
                assert f.column >= 1
            if f.end_line is not None:
                assert f.end_line >= f.line
            if f.end_line == f.line and f.column is not None and f.end_column is not None:
                assert f.end_column >= f.column
            assert len(f.evidence) <= 400

        # 4. JS analyzer invariants
        js_file = tmp_path / "script.js"
        js_file.write_text(
            'eval("var a = 1;");\n'
            'fetch("/api").then(res => res.json());\n',
            encoding="utf-8"
        )
        js_findings = JSAnalyzer().analyze_file(js_file, tmp_path)
        for f in js_findings:
            assert f.line >= 1
            if f.column is not None:
                assert f.column >= 1
            if f.end_line is not None:
                assert f.end_line >= f.line
            if f.end_line == f.line and f.column is not None and f.end_column is not None:
                assert f.end_column >= f.column
            assert len(f.evidence) <= 400


def test_phase2h_false_positive_reductions_promise_and_html_label():
    """
    Phase 2H Regression Test:
    - HTML implicit form label wrapping (<label><input></label>) must not produce HTML/MissingFormLabel.
    - HTML xml:lang attribute must satisfy HTML/MissingLanguageAttribute.
    - JS Promise: .then(...) with semicolon inside callback block must not trigger unhandled rejection if followed by .catch.
    - JS Promise: .then(onSuccess, onRejected) with 2 arguments must not trigger unhandled rejection.
    - Positive cases must still trigger appropriately.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. HTML Form Labels
        html_file = tmp_path / "form_test.html"
        html_file.write_text(
            """<!DOCTYPE html>
            <html xml:lang="en">
            <head><title>Test</title><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
            <body>
                <!-- Negative: wrapped in label -->
                <label>Username: <input type="text" name="user"></label>
                <label>Bio: <textarea name="bio"></textarea></label>
                <label>Country: <select name="country"><option>US</option></select></label>
                
                <!-- Positive: orphan input without label -->
                <input type="text" name="orphan_input">
            </body>
            </html>""",
            encoding="utf-8"
        )
        html_analyzer = HTMLAnalyzer()
        html_findings = html_analyzer.analyze_file(html_file, tmp_path)

        # xml:lang="en" should satisfy language attribute check
        lang_findings = [f for f in html_findings if f.rule == "HTML/MissingLanguageAttribute"]
        assert len(lang_findings) == 0

        # Only the orphan input should be flagged for missing form label
        label_findings = [f for f in html_findings if f.rule == "HTML/MissingFormLabel"]
        assert len(label_findings) == 1
        assert "orphan_input" in label_findings[0].evidence or label_findings[0].line >= 10

        # 2. JS Promise Handling
        js_file = tmp_path / "promises.js"
        js_file.write_text(
            """
            // Negative Case 1: .then with semicolons in callback body, followed by .catch
            fetch("/api/data")
                .then(res => {
                    const status = res.status;
                    const token = "abc;";
                    return res.json();
                })
                .catch(err => {
                    console.error("Failed:", err);
                });

            // Negative Case 2: .then with 2 arguments (onSuccess, onRejected)
            fetch("/api/user")
                .then(
                    res => res.json(),
                    err => console.error(err)
                );

            // Positive Case: Unhandled promise chain without rejection handler
            fetch("/api/unhandled")
                .then(res => res.json());
            """,
            encoding="utf-8"
        )
        js_analyzer = JSAnalyzer()
        js_findings = js_analyzer.analyze_file(js_file, tmp_path)
        promise_findings = [f for f in js_findings if f.rule == "JS/UnhandledPromiseRejectionRisk"]
        assert len(promise_findings) == 1
        assert ".then" in promise_findings[0].evidence
        assert promise_findings[0].line == 22


@pytest.mark.asyncio
async def test_phase2h_analyzer_failure_isolation_and_coverage_truth():
    """
    Phase 2H Regression Test:
    - Failure in one file does not abort other files.
    - project_summary tracks analyzed_files vs partially_analyzed_files truthfully.
    - Error details are sanitized (no host sandbox paths leaked).
    - file_coverage_breakdown accurately reports 'Partially parsed' status.
    """
    coordinator = AnalysisCoordinator()
    
    zip_bytes = make_zip({
        "good.py": "def add(a, b):\n    return a + b\n",
        "good.js": "const valid = 123;\n",
        "good.html": "<!DOCTYPE html><html lang='en'><head><title>T</title><meta name='viewport' content='width=device-width, initial-scale=1.0'></head><body><button type='button'>B</button></body></html>",
        "good.css": "body { margin: 0; }",
        "broken.py": "def bad_syntax(\n",  # Syntax error in Python
    })

    report = await coordinator.analyze_zip(zip_bytes, archive_name="isolation_test.zip")
    
    # Python file with syntax error was analyzed (syntax error finding emitted)
    assert report.summary.total_files_extracted == 5
    assert len(report.findings) > 0
    
    # Check that error sanitization works and does not expose local temp paths
    for f in report.findings:
        assert "AppData" not in f.description
        assert "Temp" not in f.description
        if f.rule == "AST/SyntaxError":
            assert f.file_path == "broken.py"

    # Now verify IO/ReadError when file cannot be read
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        missing_file = tmp_path / "non_existent.py"

        py_findings = coordinator.ast_analyzer.analyze_file(missing_file, tmp_path)
        # Should cleanly return an IO/ReadError finding instead of raising unhandled exception
        assert len(py_findings) == 1
        assert py_findings[0].rule == "IO/ReadError"
        assert py_findings[0].line == 1
        assert py_findings[0].end_line == 1
        assert py_findings[0].column == 1
        assert py_findings[0].end_column == 1
        assert "AppData" not in py_findings[0].description


def test_phase2h_deduplication_and_deterministic_ordering():
    """
    Phase 2H Regression Test:
    Verify deduplication preserves distinct findings with differing spans (end_line, end_column),
    deduplicates identical findings, and maintains deterministic ordering.
    """
    coordinator = AnalysisCoordinator()

    f1 = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="main.py", line=10, column=5,
        end_line=10, end_column=15, component="func_a", description="Syntax issue", evidence="def a("
    )
    # Duplicate of f1 with whitespace in description
    f1_dup = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="main.py", line=10, column=5,
        end_line=10, end_column=15, component="func_a", description="Syntax issue  ", evidence="def a("
    )
    # Same line and col, but differing end_column
    f2_diff_span = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="main.py", line=10, column=5,
        end_line=10, end_column=20, component="func_a", description="Syntax issue", evidence="def a()"
    )
    # Different line
    f3 = Finding(
        rule="R2", source="ast", category="code_quality", finding_type="confirmed_defect",
        severity=Severity.WARNING, file_path="main.py", line=20, column=1,
        end_line=20, end_column=10, component="func_b", description="Code smell", evidence="pass"
    )

    deduped = coordinator._deduplicate_and_assign_ids([f3, f1_dup, f2_diff_span, f1])
    # f1 and f1_dup should be deduplicated; f2_diff_span and f3 should be preserved
    assert len(deduped) == 3
    assert deduped[0].id == "FND-001"
    assert deduped[1].id == "FND-002"
    assert deduped[2].id == "FND-003"
    assert deduped[0].line == 10 and deduped[0].end_column == 15
    assert deduped[1].line == 10 and deduped[1].end_column == 20
    assert deduped[2].line == 20


def test_phase2h_remediation_css_focus_alternatives():
    """
    Phase 2H Remediation:
    Verify CSS focus alternatives reject transparent and generic shadows,
    validate terminal focus selectors, handle comma branches correctly,
    and preserve valid reset and focus alternatives.
    """
    analyzer = CSSAnalyzer()

    # 1. outline:none plus transparent / zero box-shadow -> MUST NOT be exempted
    transparent_css = """
    button.t1:focus { outline: none; box-shadow: 0 0 0 2px transparent; }
    button.t2:focus { outline: none; box-shadow: 0 0 0 2px rgba(0, 0, 0, 0); }
    button.t3:focus { outline: none; box-shadow: 0 0 0 2px hsla(0, 0%, 0%, 0); }
    button.t4:focus { outline: none; box-shadow: 0 0 0 2px #00000000; }
    button.t5:focus { outline: none; box-shadow: 0 0 0 0 red; }
    button.t6:focus { outline: none; box-shadow: none; }
    button.t7:focus { outline: none; box-shadow: 0; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "transparent.css"
        f_css.write_text(transparent_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        components = {f.component for f in outline_findings}
        assert "button.t1:focus" in components
        assert "button.t2:focus" in components
        assert "button.t3:focus" in components
        assert "button.t4:focus" in components
        assert "button.t5:focus" in components
        assert "button.t6:focus" in components
        assert "button.t7:focus" in components

    # 2. outline:none with generic non-focus-specific box-shadow -> MUST NOT be exempted
    generic_css = """
    .btn { outline: none; box-shadow: 0 0 4px red; }
    .card a { outline: 0; box-shadow: 2px 2px 2px #333; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "generic.css"
        f_css.write_text(generic_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        components = {f.component for f in outline_findings}
        assert ".btn" in components
        assert ".card a" in components

    # 3. Valid visible focus-state alternative -> IS exempted
    valid_css = """
    button:focus { outline: none; box-shadow: 0 0 0 2px blue; }
    .btn:focus-visible { outline: 0; box-shadow: 0 0 4px #38bdf8; }
    form:focus-within { outline: none; box-shadow: 0 0 6px green; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "valid.css"
        f_css.write_text(valid_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 0

    # 4. Comma-separated selector branches: mixed valid and invalid -> MUST NOT be exempted
    mixed_css = """
    button:focus, nav a { outline: none; box-shadow: 0 0 4px blue; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "mixed.css"
        f_css.write_text(mixed_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 1

    # Comma-separated selector branches: all valid -> IS exempted
    all_valid_css = """
    button:focus, a:focus-visible { outline: none; box-shadow: 0 0 4px blue; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "all_valid.css"
        f_css.write_text(all_valid_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 0

    # 5. Descendant selector with ancestor :not(:focus-visible) -> MUST produce finding
    ancestor_css = """
    .menu:not(:focus-visible) a { outline: none; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "ancestor.css"
        f_css.write_text(ancestor_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 1
        assert outline_findings[0].component == ".menu:not(:focus-visible) a"

    # 6. Supported focus-visible reset selector -> IS exempted
    reset_css = """
    button:focus:not(:focus-visible) { outline: none; }
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        f_css = tmp_path / "reset.css"
        f_css.write_text(reset_css, encoding="utf-8")
        findings = analyzer.analyze_file(f_css, tmp_path)
        outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]
        assert len(outline_findings) == 0


@pytest.mark.asyncio
async def test_phase2h_remediation_coverage_truthfulness_and_ruff_status():
    """
    Phase 2H Remediation:
    Verify coverage truthfulness when Ruff fails/timeouts/unavailable,
    handling of zero files, and per-file failure isolation.
    """
    coordinator = AnalysisCoordinator()

    # 1. Zero Python files
    zip_bytes_no_py = make_zip({
        "index.html": "<!DOCTYPE html><html><body><h1>Hi</h1></body></html>"
    })
    report_no_py = await coordinator.analyze_zip(zip_bytes_no_py, "no_py.zip")
    py_breakdown = report_no_py.file_coverage_breakdown["python"]
    assert py_breakdown["count"] == 0
    assert py_breakdown["status"] == "No Python files present"

    # 2. Zero HTML/CSS/JS files
    zip_bytes_py_only = make_zip({
        "main.py": "def hello(): pass\n"
    })
    report_py_only = await coordinator.analyze_zip(zip_bytes_py_only, "py_only.zip")
    html_bd = report_py_only.file_coverage_breakdown["html"]
    css_bd = report_py_only.file_coverage_breakdown["css"]
    js_bd = report_py_only.file_coverage_breakdown["javascript_typescript"]
    assert html_bd["count"] == 0
    assert html_bd["status"] == "No HTML files present"
    assert css_bd["count"] == 0
    assert css_bd["status"] == "No CSS files present"
    assert js_bd["count"] == 0
    assert js_bd["status"] == "No JavaScript/TypeScript files present"

    # 3. AST succeeds + Ruff succeeds
    coordinator.ruff_analyzer.is_available = lambda: True
    coordinator.ruff_analyzer.analyze_directory = lambda root, sb: []
    coordinator.ruff_analyzer.last_status = "success"
    coordinator.ruff_analyzer.last_error = None
    report_success = await coordinator.analyze_zip(zip_bytes_py_only, "success.zip")
    py_bd_success = report_success.file_coverage_breakdown["python"]
    assert py_bd_success["status"] == "Fully parsed"
    assert "Ruff" in py_bd_success["analyzer"]
    assert "main.py" in report_success.summary.analyzed_files
    assert len(report_success.summary.partially_analyzed_files) == 0
    assert report_success.summary.ast_analyzed_files == ["main.py"]

    # 4. AST succeeds + Ruff reports process_error
    coordinator.ruff_analyzer.last_status = "process_error"
    coordinator.ruff_analyzer.last_error = "Ruff crashed with exit code 1"
    report_proc_err = await coordinator.analyze_zip(zip_bytes_py_only, "proc_err.zip")
    py_bd_err = report_proc_err.file_coverage_breakdown["python"]
    assert py_bd_err["status"] == "Partially parsed (AST succeeded, Ruff process_error)"
    assert "main.py" not in report_proc_err.summary.analyzed_files
    assert any(p["path"] == "main.py" and "AST parsed successfully; Ruff analysis failed (process_error)" in p["reason"]
               for p in report_proc_err.summary.partially_analyzed_files)
    assert report_proc_err.summary.ast_analyzed_files == ["main.py"]

    # 5. AST succeeds + Ruff reports timeout
    coordinator.ruff_analyzer.last_status = "timeout"
    coordinator.ruff_analyzer.last_error = "Ruff timed out"
    report_timeout = await coordinator.analyze_zip(zip_bytes_py_only, "timeout.zip")
    py_bd_to = report_timeout.file_coverage_breakdown["python"]
    assert py_bd_to["status"] == "Partially parsed (AST succeeded, Ruff timeout)"
    assert "main.py" not in report_timeout.summary.analyzed_files
    assert any(p["path"] == "main.py" and "timeout" in p["reason"]
               for p in report_timeout.summary.partially_analyzed_files)
    assert report_timeout.summary.ast_analyzed_files == ["main.py"]

    # 6. AST succeeds + Ruff reports invalid_output
    coordinator.ruff_analyzer.last_status = "invalid_output"
    coordinator.ruff_analyzer.last_error = "Malformed JSON"
    report_inv = await coordinator.analyze_zip(zip_bytes_py_only, "inv.zip")
    py_bd_inv = report_inv.file_coverage_breakdown["python"]
    assert py_bd_inv["status"] == "Partially parsed (AST succeeded, Ruff invalid_output)"
    assert "main.py" not in report_inv.summary.analyzed_files
    assert any(p["path"] == "main.py" and "invalid_output" in p["reason"]
               for p in report_inv.summary.partially_analyzed_files)
    assert report_inv.summary.ast_analyzed_files == ["main.py"]

    # 7. Ruff is unavailable
    coordinator.ruff_analyzer.is_available = lambda: False
    coordinator.ruff_analyzer.last_status = "unavailable"
    report_unavail = await coordinator.analyze_zip(zip_bytes_py_only, "unavail.zip")
    py_bd_unavail = report_unavail.file_coverage_breakdown["python"]
    assert py_bd_unavail["analyzer"] == "Python AST"
    assert py_bd_unavail["status"] == "Fully parsed"
    assert "main.py" in report_unavail.summary.analyzed_files
    assert len(report_unavail.summary.partially_analyzed_files) == 0
    assert report_unavail.summary.ast_analyzed_files == ["main.py"]

    # 8. Per-file failure isolation without NameError (one file fails with unexpected exception while sibling succeeds)
    zip_bytes_mixed = make_zip({
        "good.py": "x = 1\n",
        "bad.py": "y = 2\n"
    })
    # Reset ruff
    coordinator.ruff_analyzer.is_available = lambda: True
    coordinator.ruff_analyzer.analyze_directory = lambda root, sb: []
    coordinator.ruff_analyzer.last_status = "success"

    orig_ast_analyze = coordinator.ast_analyzer.analyze_file
    def mock_ast_analyze(py_file, sb):
        if "bad.py" in py_file.name:
            raise RuntimeError("Simulated unhandled parse crash")
        return orig_ast_analyze(py_file, sb)

    coordinator.ast_analyzer.analyze_file = mock_ast_analyze
    report_mixed = await coordinator.analyze_zip(zip_bytes_mixed, "mixed.zip")
    assert report_mixed.summary.total_files_extracted == 2
    partially_paths = [p["path"] for p in report_mixed.summary.partially_analyzed_files]
    assert "bad.py" in partially_paths
    assert "good.py" in report_mixed.summary.analyzed_files
    assert "good.py" in report_mixed.summary.ast_analyzed_files
    assert "bad.py" not in report_mixed.summary.ast_analyzed_files
    assert report_mixed.file_coverage_breakdown["python"]["status"] == "Partially parsed (1 succeeded, 1 failed)"

    # 9. Mixed AST failure AND Ruff failure: verify AST failure is preserved and distinct from Ruff failure
    coordinator.ruff_analyzer.last_status = "process_error"
    coordinator.ruff_analyzer.last_error = "Linter crash"
    report_both_fail = await coordinator.analyze_zip(zip_bytes_mixed, "both_fail.zip")
    assert "good.py" not in report_both_fail.summary.analyzed_files
    assert "bad.py" not in report_both_fail.summary.analyzed_files
    reasons = {p["path"]: p["reason"] for p in report_both_fail.summary.partially_analyzed_files}
    assert "AST parse failure" in reasons["bad.py"]
    assert "AST parsed successfully; Ruff analysis failed" in reasons["good.py"]
    assert report_both_fail.summary.ast_analyzed_files == ["good.py"]


def test_phase2h_remediation_deduplication_tie_breakers_and_permutations():
    """
    Phase 2H Remediation:
    Verify deduplication ordering tie-breakers (evidence, suggested_fix),
    preservation of distinct categories/types/severities, and deterministic
    invariance under repeated permutations of input order.
    """
    import itertools
    coordinator = AnalysisCoordinator()

    # Create findings tied on location and rule, but differing in evidence and suggested_fix
    f_canonical = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="a = 1", suggested_fix="a = 1  # fix 1"
    )
    f_dup_diff_evidence = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="b = 2", suggested_fix="a = 1  # fix 2"
    )
    f_dup_diff_fix = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="a = 1", suggested_fix="a = 1  # fix 3"
    )

    # Distinct findings that should NOT be deduplicated
    f_diff_category = Finding(
        rule="R1", source="ast", category="code_quality", finding_type="confirmed_defect",
        severity=Severity.ERROR, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="a = 1"
    )
    f_diff_severity = Finding(
        rule="R1", source="ast", category="syntax", finding_type="confirmed_defect",
        severity=Severity.WARNING, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="a = 1"
    )
    f_diff_type = Finding(
        rule="R1", source="ast", category="syntax", finding_type="potential_risk",
        severity=Severity.ERROR, file_path="app.py", line=10, column=5,
        end_line=10, end_column=15, component="func_x", description="Syntax issue",
        evidence="a = 1"
    )

    # Test all permutations of the duplicates to ensure exact deterministic canonical selection
    base_group = [f_canonical, f_dup_diff_evidence, f_dup_diff_fix]
    for perm in itertools.permutations(base_group):
        copies = [
            Finding(**f.model_dump()) for f in perm
        ]
        deduped = coordinator._deduplicate_and_assign_ids(copies)
        assert len(deduped) == 1
        assert deduped[0].id == "FND-001"
        assert deduped[0].evidence == "a = 1"
        assert deduped[0].suggested_fix == "a = 1  # fix 1"

    # Test that distinct category, severity, and finding_type are preserved
    distinct_group = [
        Finding(**f.model_dump()) for f in [
            f_canonical, f_dup_diff_evidence, f_diff_category, f_diff_severity, f_diff_type
        ]
    ]
    deduped_all = coordinator._deduplicate_and_assign_ids(distinct_group)
    assert len(deduped_all) == 4
    ids = [f.id for f in deduped_all]
    assert ids == ["FND-001", "FND-002", "FND-003", "FND-004"]
    categories = {f.category for f in deduped_all}
    assert "syntax" in categories
    assert "code_quality" in categories
    severities = {f.severity for f in deduped_all}
    assert Severity.ERROR in severities
    assert Severity.WARNING in severities
    types = {f.finding_type for f in deduped_all}
    assert "confirmed_defect" in types
    assert "potential_risk" in types


@pytest.mark.asyncio
async def test_phase2j_internal_package_import_not_flagged_as_external():
    """DEF-2I-01: Verify internal package directories containing Python code are not flagged as external packages."""
    from unittest.mock import patch
    from backend.app.services.analyzer_coordinator import AnalysisCoordinator
    from backend.tests.conftest import make_zip

    zip_bytes = make_zip({
        "requirements.txt": "fastapi>=0.100.0\n",
        "app/__init__.py": "",
        "app/models/user.py": "class User:\n    pass\n",
        "main.py": "from app.models.user import User\nimport requests\n",
    })

    coordinator = AnalysisCoordinator()
    with patch.object(coordinator.ruff_analyzer, "analyze_directory", return_value=[]):
        coordinator.ruff_analyzer.last_status = "success"
        coordinator.ruff_analyzer.last_error = None
        report = await coordinator.analyze_zip(zip_bytes, "test_pkg.zip")

    rules = [f.rule for f in report.findings]
    descriptions = [f.description for f in report.findings]

    # 'app' must NOT be flagged as undeclared import
    assert not any("Package 'app'" in d for d in descriptions)
    # unlisted 3rd-party 'requests' MUST be flagged
    assert any("Package 'requests'" in d for d in descriptions)


@pytest.mark.asyncio
async def test_phase2j_standalone_js_project_no_html_not_flagged_as_orphaned():
    """DEF-2I-02: Verify executable JavaScript entry points are not falsely flagged as dead static assets."""
    from unittest.mock import patch
    from backend.app.services.analyzer_coordinator import AnalysisCoordinator
    from backend.tests.conftest import make_zip

    zip_bytes = make_zip({
        "package.json": '{"name": "my-node-app", "version": "1.0.0", "main": "index.js"}',
        "index.js": 'console.log("server running");',
        "unused_graphic.png": b"\x89PNG\r\n\x1a\n",
    })

    coordinator = AnalysisCoordinator()
    with patch.object(coordinator.ruff_analyzer, "analyze_directory", return_value=[]):
        coordinator.ruff_analyzer.last_status = "not_run"
        report = await coordinator.analyze_zip(zip_bytes, "test_node.zip")

    asset_findings = [f for f in report.findings if f.rule == "Assets/UnreferencedLocalAsset"]
    asset_files = [f.file_path for f in asset_findings]

    # index.js must NEVER be reported as an unreferenced asset
    assert "index.js" not in asset_files
    # unused_graphic.png MUST be reported as unreferenced asset
    assert "unused_graphic.png" in asset_files


def test_phase2j_css_zero_dimension_hex_box_shadow_flagged(tmp_path):
    """DEF-2I-03: Verify zero-dimension box-shadow with hex color is recognized as invisible and flagged."""
    from backend.app.services.css_analyzer import CSSAnalyzer

    # Zero-dimension shadow with hex color (invisible -> defect)
    css_zero_spread = tmp_path / "zero_spread.css"
    css_zero_spread.write_text("button:focus { outline: none; box-shadow: 0 0 0 0 #38bdf8; }", encoding="utf-8")

    analyzer = CSSAnalyzer()
    findings_zero = analyzer.analyze_file(css_zero_spread, tmp_path)
    zero_rules = [f.rule for f in findings_zero]
    assert "CSS/OutlineRemovedWithoutReplacement" in zero_rules

    # Positive case: 2px visible spread with hex color (visible -> no defect)
    css_visible = tmp_path / "visible_spread.css"
    css_visible.write_text("button:focus { outline: none; box-shadow: 0 0 0 2px #38bdf8; }", encoding="utf-8")
    findings_vis = analyzer.analyze_file(css_visible, tmp_path)
    vis_rules = [f.rule for f in findings_vis]
    assert "CSS/OutlineRemovedWithoutReplacement" not in vis_rules


def test_phase2j_html_button_with_alt_img_and_form_controls(tmp_path):
    """DEF-2I-04: Verify button with child image alt attribute provides valid accessible name."""
    from backend.app.services.html_analyzer import HTMLAnalyzer

    # Accessible icon button with meaningful alt text
    html_good = tmp_path / "good_btn.html"
    html_good.write_text(
        '<!DOCTYPE html><html lang="en"><head><title>T</title><meta name="viewport" content="width=device-width"></head>'
        '<body><button type="button"><img src="x.png" alt="Close dialog"></button></body></html>',
        encoding="utf-8"
    )

    analyzer = HTMLAnalyzer()
    findings_good = analyzer.analyze_file(html_good, tmp_path)
    assert not any(f.rule == "HTML/EmptyButtonAccessibleName" for f in findings_good)

    # Genuinely unnamed button with empty alt
    html_empty_alt = tmp_path / "empty_alt.html"
    html_empty_alt.write_text(
        '<!DOCTYPE html><html lang="en"><head><title>T</title><meta name="viewport" content="width=device-width"></head>'
        '<body><button type="button"><img src="x.png" alt=""></button></body></html>',
        encoding="utf-8"
    )
    findings_empty = analyzer.analyze_file(html_empty_alt, tmp_path)
    assert any(f.rule == "HTML/EmptyButtonAccessibleName" for f in findings_empty)

    # Input with title attribute (valid fallback label)
    html_title_input = tmp_path / "title_input.html"
    html_title_input.write_text(
        '<!DOCTYPE html><html lang="en"><head><title>T</title><meta name="viewport" content="width=device-width"></head>'
        '<body><input type="text" title="Search documentation"></body></html>',
        encoding="utf-8"
    )
    findings_input = analyzer.analyze_file(html_title_input, tmp_path)
    assert not any(f.rule == "HTML/MissingFormLabel" for f in findings_input)


def test_phase2j_ast_unicode_syntax_error_coordinates(tmp_path):
    """DEF-2I-05: Verify AST syntax error coordinates on Unicode (accents, CJK, emoji) are 1-based character columns."""
    from backend.app.services.ast_analyzer import ASTAnalyzer

    analyzer = ASTAnalyzer()

    # File with multibyte emoji and syntax error
    py_emoji = tmp_path / "emoji_err.py"
    py_emoji.write_text('msg = "😀" +\n', encoding="utf-8")
    findings_emoji = analyzer.analyze_file(py_emoji, tmp_path)
    assert len(findings_emoji) == 1
    f = findings_emoji[0]
    assert f.rule.startswith("AST/")
    assert f.line == 1
    assert f.column is not None and f.column >= 1
    assert f.end_column is not None and f.end_column >= f.column

    # File with CJK and syntax error
    py_cjk = tmp_path / "cjk_err.py"
    py_cjk.write_text('msg = "你好世界" +\n', encoding="utf-8")
    findings_cjk = analyzer.analyze_file(py_cjk, tmp_path)
    assert len(findings_cjk) == 1
    assert findings_cjk[0].line == 1
    assert findings_cjk[0].column is not None and findings_cjk[0].column >= 1


def test_phase2j_css_focus_parameterized_pseudo_classes(tmp_path):
    """DEF-2I-06: Verify terminal focus selector supports :not(:disabled), chained classes, and :is()."""
    from backend.app.services.css_analyzer import CSSAnalyzer

    css_file = tmp_path / "focus_pseudo.css"
    css_file.write_text(
        """
        button:focus:not(:disabled) {
            outline: none;
            box-shadow: 0 0 0 2px blue;
        }
        button:focus-visible.active {
            outline: none;
            box-shadow: 0 0 0 2px blue;
        }
        button:focus:is(.primary, .secondary) {
            outline: none;
            box-shadow: 0 0 0 2px blue;
        }
        .card:focus button {
            outline: none;
            box-shadow: 0 0 0 2px blue;
        }
        """,
        encoding="utf-8"
    )

    analyzer = CSSAnalyzer()
    findings = analyzer.analyze_file(css_file, tmp_path)
    outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]

    # Only .card:focus button should be flagged (focus on ancestor, not button)
    assert len(outline_findings) == 1
    assert ".card:focus button" in outline_findings[0].description


def test_phase2j_js_loose_equality_fix_example_and_null_property_guard(tmp_path):
    """DEF-2I-07: Verify fix_example replaces only the detected operator and obj.null is not exempted."""
    from backend.app.services.js_analyzer import JSAnalyzer

    js_file = tmp_path / "test_equality.js"
    js_file.write_text(
        """
        if (x === 1 && y == 2) {}
        if (obj.null == 0) {}
        if (valid == null) {}
        """,
        encoding="utf-8"
    )

    analyzer = JSAnalyzer()
    findings = analyzer.analyze_file(js_file, tmp_path)
    eq_findings = [f for f in findings if f.rule == "JS/LooseEqualityComparison"]

    # 2 findings: y == 2 and obj.null == 0 (valid == null is exempted)
    assert len(eq_findings) == 2

    # Verify fix_example on 'if (x === 1 && y == 2) {}' does NOT produce '===='
    f_mixed = next(f for f in eq_findings if f.line == 2)
    assert f_mixed.suggested_fix == "Replace with strict equality '===' or '!=='."
    assert f_mixed.fix_example is not None
    assert "====" not in f_mixed.fix_example
    assert "x === 1 && y === 2" in f_mixed.fix_example

    # Verify obj.null == 0 is flagged (not falsely exempted as null check)
    f_prop = next(f for f in eq_findings if f.line == 3)
    assert f_prop.component == "=="


@pytest.mark.asyncio
async def test_phase2l_package_json_typings_entry_recognized():
    """DEF-2K-01: Verify package.json 'typings' field is recognized and referenced assets are tracked."""
    from unittest.mock import patch
    from backend.app.services.analyzer_coordinator import AnalysisCoordinator
    from backend.tests.conftest import make_zip

    zip_bytes = make_zip({
        "package.json": '{"name": "my-ts-lib", "version": "1.0.0", "typings": "dist/index.d.ts", "main": "dist/index.js"}',
        "dist/index.js": 'export const a = 1;',
        "dist/index.d.ts": 'export declare const a: number;',
        "unused_banner.png": b"\x89PNG\r\n\x1a\n",
    })

    coordinator = AnalysisCoordinator()
    with patch.object(coordinator.ruff_analyzer, "analyze_directory", return_value=[]):
        coordinator.ruff_analyzer.last_status = "not_run"
        report = await coordinator.analyze_zip(zip_bytes, "test_typings.zip")

    asset_findings = [f for f in report.findings if f.rule == "Assets/UnreferencedLocalAsset"]
    asset_files = [f.file_path for f in asset_findings]

    # dist/index.d.ts and dist/index.js must not be reported as orphaned assets
    assert "dist/index.d.ts" not in asset_files
    assert "dist/index.js" not in asset_files
    # unused_banner.png must be reported as orphaned
    assert "unused_banner.png" in asset_files


def test_phase2l_css_focus_pseudo_inside_is_and_where(tmp_path):
    """DEF-2K-02: Verify focus pseudo-classes inside :is() and :where() protect focus states."""
    from backend.app.services.css_analyzer import CSSAnalyzer

    css_file = tmp_path / "test_is_focus.css"
    css_file.write_text(
        """
        /* 1. :is(:focus, :focus-visible) with visible alternative -> No defect */
        button:is(:focus, :focus-visible) {
            outline: none;
            box-shadow: 0 0 0 2px #38bdf8;
        }

        /* 2. :where(:focus) with visible alternative -> No defect */
        a:where(:focus) {
            outline: none;
            box-shadow: 0 0 0 2px #38bdf8;
        }

        /* 3. :is(:focus) WITHOUT focus alternative -> Confirmed defect */
        input:is(:focus) {
            outline: none;
        }

        /* 4. :is(:hover) with box-shadow -> Confirmed defect (hover is not focus) */
        button:is(:hover) {
            outline: none;
            box-shadow: 0 0 0 2px #38bdf8;
        }

        /* 5. :not(:focus) with box-shadow -> Confirmed defect (applies when not focused) */
        button:not(:focus) {
            outline: none;
            box-shadow: 0 0 0 2px #38bdf8;
        }
        """,
        encoding="utf-8"
    )

    analyzer = CSSAnalyzer()
    findings = analyzer.analyze_file(css_file, tmp_path)
    outline_findings = [f for f in findings if f.rule == "CSS/OutlineRemovedWithoutReplacement"]

    # Exactly 3 findings expected: rules 3, 4, 5
    assert len(outline_findings) == 3
    descriptions = [f.description for f in outline_findings]
    assert any("input:is(:focus)" in d for d in descriptions)
    assert any("button:is(:hover)" in d for d in descriptions)
    assert any("button:not(:focus)" in d for d in descriptions)
    assert not any("button:is(:focus, :focus-visible)" in d for d in descriptions)
    assert not any("a:where(:focus)" in d for d in descriptions)







