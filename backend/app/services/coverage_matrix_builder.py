"""Coverage matrix builder.

Constructs the 16-category comprehensive test coverage matrix required in every report.
Computes truthful execution statuses, exact checks performed, covered files,
counts (passed/failed/warning/skipped/unavailable), evidence locations,
reasons skipped or blocked, required capabilities, and limitations.
"""
import logging
from typing import Dict, List, Optional, Set
from backend.app.models.coverage import (
    CoverageCategoryItem,
    CoverageMatrix,
    CoverageStatus,
    VALID_COVERAGE_STATUSES
)
from backend.app.models.findings import Finding, Severity

logger = logging.getLogger(__name__)


class CoverageMatrixBuilder:
    """Builds the persistent 16-category coverage matrix."""

    def build_matrix(
        self,
        total_extracted_files: int = 0,
        python_files: Optional[List[str]] = None,
        html_files: Optional[List[str]] = None,
        css_files: Optional[List[str]] = None,
        js_files: Optional[List[str]] = None,
        json_files: Optional[List[str]] = None,
        manifest_files: Optional[List[str]] = None,
        all_findings: Optional[List[Finding]] = None,
        ruff_available: bool = False,
        ruff_status: str = "unavailable",
        inventory_data: Optional[Dict] = None,
        custom_categories: Optional[List[CoverageCategoryItem]] = None
    ) -> CoverageMatrix:
        if custom_categories is not None:
            return self._build_coverage_matrix_from_categories(custom_categories)

        categories: List[CoverageCategoryItem] = []

        # Normalize file inputs to strings to ensure schema compatibility whether Path or str are passed
        python_files = [str(f) for f in (python_files or [])]
        html_files = [str(f) for f in (html_files or [])]
        css_files = [str(f) for f in (css_files or [])]
        js_files = [str(f) for f in (js_files or [])]
        json_files = [str(f) for f in (json_files or [])]
        manifest_files = [str(f) for f in (manifest_files or [])]
        all_findings = all_findings or []
        inventory_data = inventory_data or {}

        # Tally findings by category
        findings_by_cat: Dict[str, List[Finding]] = {}
        for f in all_findings:
            findings_by_cat.setdefault(f.category, []).append(f)

        def count_severities(items: List[Finding]):
            errors = sum(1 for x in items if x.severity == Severity.ERROR)
            warns = sum(1 for x in items if x.severity == Severity.WARNING)
            return errors, warns

        total_source_files = len(python_files) + len(html_files) + len(css_files) + len(js_files) + len(json_files)

        # 1. Archive and input validation
        cat1_items = [
            "Zip stream signature and header inspection",
            "Path traversal defense (no relative '../', no absolute Unix, no Windows drive letters)",
            "Uncompressed total size limit enforcement (60MB ceiling)",
            "Single file size limit enforcement (10MB ceiling)",
            "Maximum file count ceiling (500 files)",
            "Archive bomb compression ratio defense (<100:1 ratio)",
            "Symlink metadata inspection & rejection",
            "Case collision & Unicode NFC/NFD normalization checks",
            "Windows reserved device name rejection (CON, NUL, AUX, COM1-9, LPT1-9)",
            "Trailing dot and space path defense",
            "Zero-write rejection rollback preservation"
        ]
        categories.append(CoverageCategoryItem(
            category_id="archive_and_input_validation",
            name="Archive and input validation",
            status=CoverageStatus.TESTED,
            exact_checks=cat1_items,
            files_covered=["Uploaded archive stream and all extracted member entries"],
            files_covered_count=total_extracted_files,
            coverage_denominator=total_extracted_files,
            coverage_percentage=100.0 if total_extracted_files > 0 else 0.0,
            passed_count=len(cat1_items),
            failed_count=0,
            warning_count=0,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=["ArchiveValidator pre-extraction stream validation"],
            why_skipped_or_blocked=None,
            required_capability=None,
            limitations_and_confidence="Deterministic byte-level pre-extraction inspection. High confidence; strictly protects host filesystem."
        ))

        # 2. Language parsing and syntax
        syntax_findings = findings_by_cat.get("syntax", [])
        syn_err, syn_warn = count_severities(syntax_findings)
        cat2_checks = [
            f"Python {len(python_files)} files: AST syntax verification (ast.parse)",
            f"HTML {len(html_files)} files: HTML5 structural syntax parsing (html.parser)",
            f"CSS {len(css_files)} files: CSS declaration & rule block tokenizer",
            f"JS/TS {len(js_files)} files: Lexical token & dangerous pattern scanner",
            f"JSON {len(json_files)} files: Strict JSON format parsing (json.loads)"
        ]
        cat2_files = python_files + html_files + css_files + js_files + json_files
        categories.append(CoverageCategoryItem(
            category_id="language_parsing_and_syntax",
            name="Language parsing and syntax",
            status=CoverageStatus.TESTED,
            exact_checks=cat2_checks,
            files_covered=cat2_files[:15],
            files_covered_count=len(cat2_files),
            coverage_denominator=total_source_files,
            coverage_percentage=100.0 if total_source_files > 0 else 0.0,
            passed_count=max(0, len(cat2_files) - syn_err),
            failed_count=syn_err,
            warning_count=syn_warn,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in syntax_findings[:5]],
            why_skipped_or_blocked=None,
            required_capability=None,
            limitations_and_confidence="Python and JSON fully parsed via standard library AST/JSON parsers. HTML parsed via html.parser. CSS and JS/TS use safe tokenization without executing V8/Node engine."
        ))

        # 3. Lint and code quality
        lint_findings = findings_by_cat.get("code_quality", [])
        lint_err, lint_warn = count_severities(lint_findings)
        cat3_checks = [
            f"Python Ruff static linter ({'active' if ruff_available else 'unavailable'})",
            "Python AST bare except & duplicate dictionary key checks",
            "CSS duplicate declaration & extreme z-index checks",
            "JavaScript empty catch blocks & loose equality (==) detection",
            "Leftover debugger; statement detection"
        ]
        categories.append(CoverageCategoryItem(
            category_id="lint_and_code_quality",
            name="Lint and code quality",
            status=CoverageStatus.TESTED if ruff_available else CoverageStatus.PARTIALLY_TESTED,
            exact_checks=cat3_checks,
            files_covered=(python_files + css_files + js_files)[:15],
            files_covered_count=len(python_files) + len(css_files) + len(js_files),
            coverage_denominator=total_source_files,
            coverage_percentage=round(((len(python_files) + len(css_files) + len(js_files)) / max(1, total_source_files)) * 100.0, 1),
            passed_count=max(0, (len(python_files) + len(css_files) + len(js_files)) - len(lint_findings)),
            failed_count=lint_err,
            warning_count=lint_warn,
            skipped_count=0 if ruff_available else len(python_files),
            unavailable_count=0 if ruff_available else 1,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in lint_findings[:5]],
            why_skipped_or_blocked=None if ruff_available else "Ruff binary was unavailable on host environment.",
            required_capability="Pre-installed Ruff executable for full Python lint coverage.",
            limitations_and_confidence="Static rule checking. Dynamic type checker (mypy/pyright) and ESLint not executed without node runtime."
        ))

        # 4. Architecture and dependency analysis
        arch_findings = findings_by_cat.get("dependencies", [])
        arch_err, arch_warn = count_severities(arch_findings)
        cat4_checks = [
            "Application entry-point identification (main.py, app.py, index.html)",
            "Framework signature detection (FastAPI, Flask, Django, React, etc.)",
            "Internal module import graph resolution",
            "Dependency manifest inspection (requirements.txt, package.json, pyproject.toml)",
            "Undeclared third-party import detection",
            "Unpinned dependency detection",
            "Sensitive credentials and .env file discovery and boundary isolation"
        ]
        categories.append(CoverageCategoryItem(
            category_id="architecture_and_dependency_analysis",
            name="Architecture and dependency analysis",
            status=CoverageStatus.TESTED,
            exact_checks=cat4_checks,
            files_covered=manifest_files + python_files[:10],
            files_covered_count=len(manifest_files) + len(python_files),
            coverage_denominator=max(1, len(manifest_files) + len(python_files)),
            coverage_percentage=100.0,
            passed_count=max(0, len(cat4_checks) - len(arch_findings)),
            failed_count=arch_err,
            warning_count=arch_warn,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in arch_findings[:5]],
            why_skipped_or_blocked=None,
            required_capability=None,
            limitations_and_confidence="Static AST and manifest resolution. Dynamic package imports (e.g. importlib.import_module) are not evaluated at runtime."
        ))

        # 5. Cross-file references and assets
        xref_findings = findings_by_cat.get("cross_reference", [])
        xref_err, xref_warn = count_severities(xref_findings)
        cat5_checks = [
            "HTML <link rel='stylesheet'> targets resolved against extracted project files",
            "HTML <script src='...'> references resolved against extracted project files",
            "HTML <img src='...'> asset references verified on disk",
            "CSS @import and url(...) asset targets checked against filesystem",
            "JS/TS relative module imports (from './...') verified on disk",
            "Case-sensitivity mismatch detection for Linux deployment safety",
            "Orphaned/unreferenced asset discovery"
        ]
        cat5_files = html_files + css_files + js_files
        categories.append(CoverageCategoryItem(
            category_id="cross_file_references_and_assets",
            name="Cross-file references and assets",
            status=CoverageStatus.TESTED,
            exact_checks=cat5_checks,
            files_covered=cat5_files[:15],
            files_covered_count=len(cat5_files),
            coverage_denominator=max(1, len(cat5_files)),
            coverage_percentage=100.0,
            passed_count=max(0, len(cat5_files) - len(xref_findings)),
            failed_count=xref_err,
            warning_count=xref_warn,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in xref_findings[:5]],
            why_skipped_or_blocked=None,
            required_capability=None,
            limitations_and_confidence="Resolves all static relative paths. Dynamically constructed URL strings or runtime CDN URLs are exempted."
        ))

        # 6. Runtime execution tests
        categories.append(CoverageCategoryItem(
            category_id="runtime_execution_tests",
            name="Runtime execution tests",
            status=CoverageStatus.BLOCKED,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=len(python_files) + len(js_files),
            unavailable_count=1,
            evidence_locations=[],
            why_skipped_or_blocked="Never execute, import, evaluate, build, install, launch, or test uploaded project code on the Windows host. Host execution is strictly forbidden to prevent arbitrary code execution, privilege escalation, or host compromise.",
            required_capability="Disposable, isolated micro-VM or hardened container sandbox with non-root UID, dropped Linux capabilities, read-only rootfs, and strict CPU/RAM limits.",
            limitations_and_confidence="Zero runtime code execution occurred. No unit tests, integration tests, or commands were launched."
        ))

        # 7. API and integration tests
        categories.append(CoverageCategoryItem(
            category_id="api_and_integration_tests",
            name="API and integration tests",
            status=CoverageStatus.BLOCKED,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=len(inventory_data.get("discovered_routes", [])),
            unavailable_count=1,
            evidence_locations=[],
            why_skipped_or_blocked="Cannot spin up backend HTTP servers (FastAPI/Django/Flask/Express) on the Windows host without breaking isolation boundaries.",
            required_capability="Ephemeral container worker capable of launching the server inside an isolated network sandbox and firing synthetic HTTP requests.",
            limitations_and_confidence="Route definitions were statically discovered from AST, but endpoints were not queried over HTTP."
        ))

        # 8. Browser rendering and visual inspection
        categories.append(CoverageCategoryItem(
            category_id="browser_rendering_and_visual_inspection",
            name="Browser rendering and visual inspection",
            status=CoverageStatus.BLOCKED,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=len(html_files),
            unavailable_count=1,
            evidence_locations=[],
            why_skipped_or_blocked="Verified isolated execution sandbox is not available (Docker daemon not running; Windows host execution prohibited). Real browser rendering cannot run without an isolated boundary.",
            required_capability="Isolated browser testing worker running Playwright inside a disposable Linux container with Xvfb/Chromium and a local vision model.",
            limitations_and_confidence="Zero headless browser sessions executed. Rendered DOM, element geometry, and actual pixels were not inspected."
        ))

        # 9. Pixel/image comparison
        categories.append(CoverageCategoryItem(
            category_id="pixel_image_comparison",
            name="Pixel/image comparison",
            status=CoverageStatus.NOT_IMPLEMENTED,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[],
            why_skipped_or_blocked="No design reference screenshot was supplied with the upload, and rendered screenshots were not captured.",
            required_capability="Uploaded reference screenshots, rendered browser snapshots, and perceptual diff algorithm (e.g. SSIM / pixelmatch).",
            limitations_and_confidence="Pixel-perfect comparison cannot be claimed without rendered target screenshots."
        ))

        # 10. Responsive layouts
        resp_findings = [f for f in all_findings if f.rule in ("HTML/MissingViewportMeta", "CSS/FixedWidthOverflowRisk", "CSS/ViewportWidthScrollbarHazard")]
        resp_err, resp_warn = count_severities(resp_findings)
        cat10_checks = [
            "HTML <meta name='viewport'> responsive configuration check",
            "CSS fixed-width container layout check (>600px without max-width)",
            "CSS 100vw viewport scrollbar hazard audit"
        ]
        categories.append(CoverageCategoryItem(
            category_id="responsive_layouts",
            name="Responsive layouts",
            status=CoverageStatus.PARTIALLY_TESTED,
            exact_checks=cat10_checks,
            files_covered=(html_files + css_files)[:10],
            files_covered_count=len(html_files) + len(css_files),
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=max(0, len(cat10_checks) - len(resp_findings)),
            failed_count=resp_err,
            warning_count=resp_warn,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in resp_findings[:5]],
            why_skipped_or_blocked="Live viewport resizing (320px mobile, 768px tablet, 1280px desktop) and rendered text-wrapping tests require browser automation in a sandbox.",
            required_capability="Playwright multi-viewport emulation inside container worker.",
            limitations_and_confidence="Static checks identify code-level layout risks; rendered multi-viewport testing was not performed. Dynamic responsive coverage percentage is undefined without browser runtime."
        ))

        # 11. Interaction and workflow testing
        categories.append(CoverageCategoryItem(
            category_id="interaction_and_workflow_testing",
            name="Interaction and workflow testing",
            status=CoverageStatus.BLOCKED,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[],
            why_skipped_or_blocked="Simulated user workflows (clicking buttons, filling forms, route navigation) require live application runtime in an isolated environment.",
            required_capability="Isolated sandbox running user journey automation scripts.",
            limitations_and_confidence="Zero user interaction tests executed."
        ))

        # 12. Accessibility
        a11y_findings = findings_by_cat.get("accessibility", [])
        a11y_err, a11y_warn = count_severities(a11y_findings)
        cat12_checks = [
            "HTML <img> missing or empty alt attribute check (WCAG 1.1.1)",
            "HTML <button> missing accessible name / aria-label check (WCAG 4.1.2)",
            "HTML form input label association check (WCAG 3.3.2)",
            "HTML <html lang='...'> document language check (WCAG 3.1.1)",
            "HTML <title> page title presence check (WCAG 2.4.2)",
            "HTML non-semantic clickable element check (role='button', tabindex)",
            "CSS :hover without matching :focus / :focus-visible check (WCAG 2.4.7)",
            "CSS outline: none removal without visible focus replacement"
        ]
        categories.append(CoverageCategoryItem(
            category_id="accessibility",
            name="Accessibility",
            status=CoverageStatus.PARTIALLY_TESTED,
            exact_checks=cat12_checks,
            files_covered=(html_files + css_files)[:15],
            files_covered_count=len(html_files) + len(css_files),
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=max(0, len(cat12_checks) - len(a11y_findings)),
            failed_count=a11y_err,
            warning_count=a11y_warn,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in a11y_findings[:5]],
            why_skipped_or_blocked="Rendered DOM tree accessibility auditing (axe-core engine) and color contrast ratio computations require browser rendering.",
            required_capability="Axe-core runtime audit executed inside Playwright browser sandbox.",
            limitations_and_confidence="Static WCAG structural rules catch markup omissions; rendered color contrast and screen reader accessibility tree require browser execution. Comprehensive WCAG compliance percentage is undefined without browser execution."
        ))

        # 13. Security
        sec_findings = findings_by_cat.get("security", [])
        sec_err, sec_warn = count_severities(sec_findings)
        cat13_checks = [
            "Pre-extraction path traversal defense (zip slip, absolute paths)",
            "Symlink metadata attack detection and rejection",
            "Archive decompression bomb defense (ratio & size checks)",
            "Sensitive credential and secret file exclusion (.env, id_rsa, *.pem)",
            "JavaScript eval() and dynamic new Function() injection detection",
            "JavaScript document.write() and innerHTML sink auditing",
            "Dangerous 'javascript:' pseudoprotocol href detection",
            "Inline HTML event handler auditing (CSP violation)",
            "Loopback-only Ollama endpoint enforcement (127.0.0.1/localhost RFC 6761)"
        ]
        categories.append(CoverageCategoryItem(
            category_id="security",
            name="Security",
            status=CoverageStatus.TESTED,
            exact_checks=cat13_checks,
            files_covered=["All uploaded project files"],
            files_covered_count=total_extracted_files,
            coverage_denominator=total_extracted_files,
            coverage_percentage=100.0 if total_extracted_files > 0 else 0.0,
            passed_count=max(0, len(cat13_checks) - len(sec_findings)),
            failed_count=sec_err,
            warning_count=sec_warn,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in sec_findings[:5]],
            why_skipped_or_blocked=None,
            required_capability=None,
            limitations_and_confidence="Static pattern and extraction security checks protect host environment and surface known vulnerabilities. Dynamic penetration testing not performed."
        ))

        # 14. Performance
        perf_findings = findings_by_cat.get("performance", [])
        perf_err, perf_warn = count_severities(perf_findings)
        cat14_checks = [
            "Static asset inventory & size distribution audit",
            "CSS unminified payload and duplicate rule audits",
            "Orphaned asset bloat detection"
        ]
        categories.append(CoverageCategoryItem(
            category_id="performance",
            name="Performance",
            status=CoverageStatus.PARTIALLY_TESTED,
            exact_checks=cat14_checks,
            files_covered=(css_files + js_files)[:10],
            files_covered_count=len(css_files) + len(js_files),
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=max(0, len(cat14_checks) - len(perf_findings)),
            failed_count=perf_err,
            warning_count=perf_warn,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in perf_findings[:5]],
            why_skipped_or_blocked="Runtime Core Web Vitals (LCP, FID, CLS, TTFB) and network waterfall timing require live browser execution.",
            required_capability="Lighthouse or Chrome DevTools Protocol performance trace in container worker.",
            limitations_and_confidence="Static asset weight and code heuristics only. Live network latencies and browser paint timings were not measured. Runtime performance coverage percentage is undefined."
        ))

        # 15. UX / product-flow analysis
        ux_findings = [f for f in all_findings if f.rule in ("HTML/DeadLinkPlaceholder", "HTML/JavascriptHref")]
        ux_err, ux_warn = count_severities(ux_findings)
        cat15_checks = [
            "Application entry-point and route discovery",
            "Static link target and route consistency mapping",
            "Dead link placeholder (href='#') detection"
        ]
        categories.append(CoverageCategoryItem(
            category_id="ux_product_flow_analysis",
            name="UX/product-flow analysis",
            status=CoverageStatus.PARTIALLY_TESTED,
            exact_checks=cat15_checks,
            files_covered=html_files[:10],
            files_covered_count=len(html_files),
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=max(0, len(cat15_checks) - len(ux_findings)),
            failed_count=ux_err,
            warning_count=ux_warn,
            skipped_count=0,
            unavailable_count=1,
            evidence_locations=[f"{f.file_path}:{f.line}" for f in ux_findings[:5]],
            why_skipped_or_blocked="End-to-end user journey validation and interactive state transitions require live application runtime.",
            required_capability="Interactive browser testing runner with user journey test specs.",
            limitations_and_confidence="Structural flow mapping and static route discovery only. User experience cannot be fully validated without live execution. UX workflow coverage percentage is undefined."
        ))

        # 16. Competitive comparison
        categories.append(CoverageCategoryItem(
            category_id="competitive_comparison",
            name="Competitive comparison",
            status=CoverageStatus.NOT_APPLICABLE,
            exact_checks=[],
            files_covered=[],
            files_covered_count=0,
            coverage_denominator=None,
            coverage_percentage=None,
            passed_count=0,
            failed_count=0,
            warning_count=0,
            skipped_count=0,
            unavailable_count=0,
            evidence_locations=[],
            why_skipped_or_blocked="No competitor reference baseline or benchmark targets were provided with the uploaded project.",
            required_capability="Competitor repository/URL and comparative benchmark specification.",
            limitations_and_confidence="Not applicable to single-project upload analysis."
        ))

        return self._build_coverage_matrix_from_categories(categories)

    def _build_coverage_matrix_from_categories(self, categories: List[CoverageCategoryItem]) -> CoverageMatrix:
        # Compute summary counts across all six recognized statuses independently and track invalid/unrecognized records
        tested_count = 0
        partial_count = 0
        blocked_count = 0
        not_implemented_count = 0
        not_tested_count = 0
        not_applicable_count = 0
        invalid_or_unknown_count = 0

        for c in categories:
            status = getattr(c, "status", None)
            if status in (CoverageStatus.TESTED, CoverageStatus.TESTED.value):
                tested_count += 1
            elif status in (CoverageStatus.PARTIALLY_TESTED, CoverageStatus.PARTIALLY_TESTED.value):
                partial_count += 1
            elif status in (CoverageStatus.BLOCKED, CoverageStatus.BLOCKED.value):
                blocked_count += 1
            elif status in (CoverageStatus.NOT_IMPLEMENTED, CoverageStatus.NOT_IMPLEMENTED.value):
                not_implemented_count += 1
            elif status in (CoverageStatus.NOT_TESTED, CoverageStatus.NOT_TESTED.value):
                not_tested_count += 1
            elif status in (CoverageStatus.NOT_APPLICABLE, CoverageStatus.NOT_APPLICABLE.value):
                not_applicable_count += 1
            else:
                invalid_or_unknown_count += 1
                cat_id = getattr(c, "category_id", "unknown")
                logger.warning(
                    "Coverage category '%s' has unrecognized or invalid status '%s'. "
                    "It will not be counted in valid status totals or mapped to NOT_TESTED.",
                    cat_id,
                    status
                )

        blocked_or_unimplemented = blocked_count + not_implemented_count
        total_count = len(categories)

        # Integrity verification: sum of recognized statuses plus invalid records must equal total_count
        reconciled_valid_sum = (
            tested_count + partial_count + blocked_count + not_implemented_count + not_tested_count + not_applicable_count
        )
        discrepancy = total_count - reconciled_valid_sum
        if discrepancy != 0:
            logger.warning(
                "Coverage matrix integrity anomaly: %d recognized status counts do not equal %d total categories. "
                "%d category record(s) have invalid/unrecognized statuses. "
                "Discrepancy is explicitly tracked in invalid_or_unknown_categories_count without altering NOT_TESTED.",
                reconciled_valid_sum, total_count, discrepancy
            )

        return CoverageMatrix(
            overall_status_statement="Static analysis completed; visual and runtime testing not performed.",
            categories=categories,
            tested_categories_count=tested_count,
            partially_tested_categories_count=partial_count,
            blocked_or_unimplemented_categories_count=blocked_or_unimplemented,
            blocked_categories_count=blocked_count,
            not_implemented_categories_count=not_implemented_count,
            not_tested_categories_count=not_tested_count,
            not_applicable_categories_count=not_applicable_count,
            total_categories_count=total_count,
            invalid_or_unknown_categories_count=invalid_or_unknown_count,
            has_status_reconciliation_anomaly=(discrepancy != 0),
            reconciliation_discrepancy_count=max(0, discrepancy)
        )
