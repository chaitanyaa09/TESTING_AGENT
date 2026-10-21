"""Coordinator that orchestrates safe multi-language static analysis, deduplication, and coverage reporting."""
import re
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Set
from backend.app.config import settings
from backend.app.models.diagnosis import DiagnosisRequest
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity
from backend.app.models.summary import AnalysisReport, ProjectSummary
from backend.app.services.archive_validator import ArchiveValidator
from backend.app.services.ast_analyzer import ASTAnalyzer
from backend.app.services.coverage_matrix_builder import CoverageMatrixBuilder
from backend.app.services.cross_reference_analyzer import CrossReferenceAnalyzer
from backend.app.services.css_analyzer import CSSAnalyzer
from backend.app.services.diagnosis.factory import get_diagnosis_provider
from backend.app.services.diagnosis.rule_based import RuleBasedDiagnosisProvider
from backend.app.services.html_analyzer import HTMLAnalyzer
from backend.app.services.js_analyzer import JSAnalyzer
from backend.app.services.browser_sandbox_worker import BrowserSandboxWorker
from backend.app.services.manifest_analyzer import ManifestAnalyzer
from backend.app.services.project_inventory import ProjectInventoryBuilder
from backend.app.services.project_scanner import ProjectScanner
from backend.app.services.ruff_analyzer import RuffAnalyzer
from backend.app.services.visual_risk_analyzer import VisualRiskAnalyzer


class AnalysisCoordinator:
    """Coordinates read-only multi-language static analysis and truth-in-testing reporting."""

    def __init__(self):
        self.validator = ArchiveValidator()
        self.ast_analyzer = ASTAnalyzer()
        self.ruff_analyzer = RuffAnalyzer()
        self.html_analyzer = HTMLAnalyzer()
        self.css_analyzer = CSSAnalyzer()
        self.js_analyzer = JSAnalyzer()
        self.visual_risk_analyzer = VisualRiskAnalyzer()
        self.coverage_builder = CoverageMatrixBuilder()
        self.browser_worker = BrowserSandboxWorker()

    @staticmethod
    def _sanitize_error_detail(err: Exception, rel_path: str, sandbox_root: Path) -> str:
        """Sanitizes exception messages to prevent exposing temporary sandbox paths or host paths."""
        raw = f"{type(err).__name__}: {str(err)}"
        sb_str = str(sandbox_root)
        raw = raw.replace(sb_str, "").replace(sb_str.replace("\\", "/"), "")
        raw = re.sub(r"[A-Za-z]:\\[^:\s\(\)\'\"]+", rel_path, raw)
        raw = re.sub(r"/(?:Users|home|tmp|var)/[^:\s\(\)\'\"]+", rel_path, raw)
        return raw[:200].strip()

    @staticmethod
    def _mark_file_failure(summary: ProjectSummary, rel_path: str, reason: str) -> None:
        """Records an unrecoverable per-file analysis failure and adjusts analyzed vs partially analyzed files."""
        if rel_path in summary.analyzed_files:
            summary.analyzed_files.remove(rel_path)
        if not any(entry.get("path") == rel_path for entry in summary.partially_analyzed_files):
            summary.partially_analyzed_files.append({"path": rel_path, "reason": reason[:300]})

    async def analyze_zip(
        self,
        file_bytes: bytes,
        archive_name: str = "project.zip",
        error_description: Optional[str] = None,
        stack_trace: Optional[str] = None,
        external_llm_consent: bool = False,
        simulate_browser_worker: bool = False
    ) -> AnalysisReport:
        start_time = time.perf_counter()

        # 1. Validate ZIP stream (bomb, traversal, limits)
        zf = self.validator.validate_zip_stream(file_bytes)

        # 2. Extract into safe isolated temporary sandbox
        with tempfile.TemporaryDirectory(prefix="ai_test_agent_") as tmp_dir:
            sandbox_path = Path(tmp_dir).resolve()
            self.validator.extract_safely(zf, sandbox_path)

            # 3. Scan files across languages, separate source from ignored/binaries
            scanner = ProjectScanner(sandbox_path)
            project_summary, python_files = scanner.scan()

            # Build project inventory (entry points, frameworks, manifests, routes, sensitive file tracking)
            inv_builder = ProjectInventoryBuilder(sandbox_path)
            project_inventory = inv_builder.build_inventory(python_files)
            project_summary.inventory = project_inventory

            # Record Ruff tool state
            project_summary.ruff_available = self.ruff_analyzer.is_available()
            project_summary.ruff_version = self.ruff_analyzer.get_version()

            all_raw_findings: List[Finding] = []

            failed_py_files: Set[str] = set()
            # 4. AST Analysis (Python strict syntax & structural checks)
            for py_file in python_files:
                rel_p = py_file.name
                try:
                    rel_p = py_file.relative_to(sandbox_path).as_posix()
                except Exception:
                    pass
                try:
                    ast_findings = self.ast_analyzer.analyze_file(py_file, sandbox_path)
                    has_fatal_error = False
                    for f in ast_findings:
                        f.category = "syntax" if f.severity == Severity.ERROR else "code_quality"
                        f.finding_type = "confirmed_defect"
                        if f.rule in ("IO/ReadError", "AST/UnexpectedParseFailure"):
                            has_fatal_error = True
                            failed_py_files.add(rel_p)
                            self._mark_file_failure(project_summary, rel_p, f.description)
                    if not has_fatal_error:
                        project_summary.ast_analyzed_files.append(rel_p)
                    all_raw_findings.extend(ast_findings)
                except Exception as e:
                    err_msg = self._sanitize_error_detail(e, rel_p, sandbox_path)
                    failed_py_files.add(rel_p)
                    self._mark_file_failure(project_summary, rel_p, f"AST parse failure: {err_msg}")
                    all_raw_findings.append(Finding(
                        rule="AST/UnexpectedParseFailure",
                        source="ast",
                        category="syntax",
                        finding_type="confirmed_defect",
                        severity=Severity.ERROR,
                        file_path=rel_p,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        description=f"AST parse failure: {err_msg}",
                        evidence="",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN
                    ))

            project_summary.ast_analyzed_files.sort()

            # 5. Ruff Analysis (Python linter, if available)
            if project_summary.ruff_available:
                ruff_findings = self.ruff_analyzer.analyze_directory(sandbox_path, sandbox_path)
                project_summary.ruff_status = self.ruff_analyzer.last_status
                project_summary.ruff_error = self.ruff_analyzer.last_error
                for rf in ruff_findings:
                    if rf.rule.endswith("E999") or rf.severity == Severity.ERROR:
                        rf.category = "syntax"
                    elif rf.rule.startswith("ruff:S"):
                        rf.category = "security"
                    else:
                        rf.category = "code_quality"
                    rf.finding_type = "confirmed_defect"
                all_raw_findings.extend(ruff_findings)

                # If Ruff failed at directory level, reconcile analyzed_files vs partially_analyzed_files
                # because the configured Python analyzer pipeline ('Python AST + Ruff') did not fully complete.
                if project_summary.ruff_status not in ("success", "not_run"):
                    ruff_err_msg = project_summary.ruff_error or "Ruff analysis terminated abnormally"
                    ruff_reason = f"AST parsed successfully; Ruff analysis failed ({project_summary.ruff_status}): {ruff_err_msg}"
                    for py_file in python_files:
                        rel_p = py_file.name
                        try:
                            rel_p = py_file.relative_to(sandbox_path).as_posix()
                        except Exception:
                            pass
                        if rel_p not in failed_py_files:
                            if rel_p in project_summary.analyzed_files:
                                project_summary.analyzed_files.remove(rel_p)
                            if not any(entry.get("path") == rel_p for entry in project_summary.partially_analyzed_files):
                                project_summary.partially_analyzed_files.append({
                                    "path": rel_p,
                                    "reason": ruff_reason[:300]
                                })
            else:
                project_summary.ruff_status = "unavailable"
                project_summary.ruff_error = "Ruff executable is not available or not installed."

            # 6. HTML Analysis (Structure, Accessibility, Forms, Viewports, Links)
            html_findings: List[Finding] = []
            failed_html_files: Set[str] = set()
            for h_file in scanner.html_files:
                rel_p = h_file.name
                try:
                    rel_p = h_file.relative_to(sandbox_path).as_posix()
                except Exception:
                    pass
                try:
                    h_res = self.html_analyzer.analyze_file(h_file, sandbox_path)
                    for f in h_res:
                        if f.rule in ("HTML/ReadError", "HTML/ParseError", "HTML/UnexpectedParseFailure"):
                            failed_html_files.add(rel_p)
                            self._mark_file_failure(project_summary, rel_p, f.description)
                    html_findings.extend(h_res)
                except Exception as e:
                    err_msg = self._sanitize_error_detail(e, rel_p, sandbox_path)
                    failed_html_files.add(rel_p)
                    self._mark_file_failure(project_summary, rel_p, f"HTML parse failure: {err_msg}")
                    html_findings.append(Finding(
                        rule="HTML/UnexpectedParseFailure",
                        source="html_analyzer",
                        category="syntax",
                        finding_type="confirmed_defect",
                        severity=Severity.ERROR,
                        file_path=rel_p,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        description=f"HTML parse failure: {err_msg}",
                        evidence="",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN
                    ))
            all_raw_findings.extend(html_findings)

            # 7. CSS Analysis (Layout risks, Overflows, Focus states, Stacking contexts)
            css_findings: List[Finding] = []
            failed_css_files: Set[str] = set()
            for c_file in scanner.css_files:
                rel_p = c_file.name
                try:
                    rel_p = c_file.relative_to(sandbox_path).as_posix()
                except Exception:
                    pass
                try:
                    c_res = self.css_analyzer.analyze_file(c_file, sandbox_path)
                    for f in c_res:
                        if f.rule in ("CSS/ReadError", "CSS/UnexpectedParseFailure"):
                            failed_css_files.add(rel_p)
                            self._mark_file_failure(project_summary, rel_p, f.description)
                    css_findings.extend(c_res)
                except Exception as e:
                    err_msg = self._sanitize_error_detail(e, rel_p, sandbox_path)
                    failed_css_files.add(rel_p)
                    self._mark_file_failure(project_summary, rel_p, f"CSS parse failure: {err_msg}")
                    css_findings.append(Finding(
                        rule="CSS/UnexpectedParseFailure",
                        source="css_analyzer",
                        category="syntax",
                        finding_type="confirmed_defect",
                        severity=Severity.ERROR,
                        file_path=rel_p,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        description=f"CSS parse failure: {err_msg}",
                        evidence="",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN
                    ))
            all_raw_findings.extend(css_findings)

            # 8. JS/TS Analysis (eval, innerHTML, unhandled promises, debugger)
            js_findings: List[Finding] = []
            failed_js_files: Set[str] = set()
            for j_file in scanner.js_files:
                rel_p = j_file.name
                try:
                    rel_p = j_file.relative_to(sandbox_path).as_posix()
                except Exception:
                    pass
                try:
                    j_res = self.js_analyzer.analyze_file(j_file, sandbox_path)
                    for f in j_res:
                        if f.rule in ("JS/ReadError", "JS/UnexpectedParseFailure"):
                            failed_js_files.add(rel_p)
                            self._mark_file_failure(project_summary, rel_p, f.description)
                    js_findings.extend(j_res)
                except Exception as e:
                    err_msg = self._sanitize_error_detail(e, rel_p, sandbox_path)
                    failed_js_files.add(rel_p)
                    self._mark_file_failure(project_summary, rel_p, f"JavaScript/TypeScript parse failure: {err_msg}")
                    js_findings.append(Finding(
                        rule="JS/UnexpectedParseFailure",
                        source="js_analyzer",
                        category="syntax",
                        finding_type="confirmed_defect",
                        severity=Severity.ERROR,
                        file_path=rel_p,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        description=f"JavaScript/TypeScript parse failure: {err_msg}",
                        evidence="",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN
                    ))
            all_raw_findings.extend(js_findings)

            # 9. Cross-File Reference & Asset Analysis (broken links, stylesheets, scripts, orphaned assets)
            try:
                cross_ref_analyzer = CrossReferenceAnalyzer(sandbox_path, scanner.all_project_files)
                xref_findings = cross_ref_analyzer.analyze_project(
                    html_files=scanner.html_files,
                    css_files=scanner.css_files,
                    js_files=scanner.js_files
                )
                all_raw_findings.extend(xref_findings)
            except Exception as e:
                err_msg = self._sanitize_error_detail(e, "project", sandbox_path)
                all_raw_findings.append(Finding(
                    rule="Assets/UnexpectedAnalyzerFailure",
                    source="cross_reference_analyzer",
                    category="cross_reference",
                    finding_type="potential_risk",
                    severity=Severity.WARNING,
                    file_path="project",
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Cross-reference analysis failure: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                ))

            # 10. Manifest & Dependency Analysis
            try:
                internal_python_stems: Set[str] = set()
                for py_p in python_files:
                    try:
                        rel = py_p.relative_to(sandbox_path)
                    except Exception:
                        rel = Path(py_p.name)
                    internal_python_stems.add(py_p.stem.lower())
                    parts = rel.parts
                    if len(parts) > 1:
                        # Top-level package directory containing Python files (e.g. 'app', 'core')
                        internal_python_stems.add(parts[0].lower())
                        # If 'src' layout, add package inside src (e.g. src/my_pkg -> my_pkg)
                        if parts[0].lower() == "src" and len(parts) > 2:
                            internal_python_stems.add(parts[1].lower())
                    if py_p.name == "__init__.py" and len(parts) > 1:
                        internal_python_stems.add(parts[-2].lower())

                manifest_analyzer = ManifestAnalyzer(sandbox_path)
                manifest_findings = manifest_analyzer.analyze(
                    python_files=python_files,
                    js_files=scanner.js_files,
                    manifest_files=scanner.manifest_files,
                    internal_python_modules=internal_python_stems,
                    imported_python_packages=inv_builder.imported_packages
                )
                all_raw_findings.extend(manifest_findings)
            except Exception as e:
                err_msg = self._sanitize_error_detail(e, "manifest", sandbox_path)
                all_raw_findings.append(Finding(
                    rule="Config/ManifestParseFailure",
                    source="manifest_analyzer",
                    category="dependencies",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path="manifest",
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Manifest analysis failure: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                ))

            # 11. Visual Risk Analysis (safe static layout risk synthesis)
            visual_risk_findings = self.visual_risk_analyzer.evaluate_risks(html_findings, css_findings)
            all_raw_findings.extend(visual_risk_findings)

            # 12. Deduplicate, harmonize, and assign stable IDs
            deduped_findings = self._deduplicate_and_assign_ids(all_raw_findings)

            # 12b. Browser Sandbox Worker Evaluation
            browser_testing_summary = await self.browser_worker.evaluate_and_run(
                sandbox_path=sandbox_path,
                discovered_html_files=scanner.html_files,
                simulate_mock_for_test=simulate_browser_worker
            )

            # 13. Build 16-Category Coverage Matrix
            coverage_matrix = self.coverage_builder.build_matrix(
                total_extracted_files=project_summary.total_files_extracted,
                python_files=[p.relative_to(sandbox_path).as_posix() for p in python_files],
                html_files=[p.relative_to(sandbox_path).as_posix() for p in scanner.html_files],
                css_files=[p.relative_to(sandbox_path).as_posix() for p in scanner.css_files],
                js_files=[p.relative_to(sandbox_path).as_posix() for p in scanner.js_files],
                json_files=[p.relative_to(sandbox_path).as_posix() for p in scanner.json_files],
                manifest_files=[p.relative_to(sandbox_path).as_posix() for p in scanner.manifest_files],
                all_findings=deduped_findings,
                ruff_available=project_summary.ruff_available,
                ruff_status=project_summary.ruff_status,
                inventory_data=project_inventory.model_dump()
            )

            # 14. Diagnosis (rule-based or configured provider with consent gating)
            diagnosis_summary = None
            if error_description or stack_trace or any(f.severity == Severity.ERROR for f in deduped_findings):
                diag_request = DiagnosisRequest(
                    error_description=error_description or ("Investigate critical static findings" if deduped_findings else None),
                    stack_trace=stack_trace
                )
                configured_provider = (settings.LLM_PROVIDER or "none").strip().lower()

                # Gating: enforce explicit consent and provider selection
                if not external_llm_consent:
                    rule_provider = RuleBasedDiagnosisProvider()
                    diag_result = await rule_provider.diagnose(
                        diag_request, deduped_findings, project_summary, sandbox_path=sandbox_path
                    )
                    if configured_provider == "openai":
                        diag_result.status_message = (
                            "External LLM ('openai') is configured on server, but user consent for external transmission "
                            "was not granted. Executed deterministic rule-based diagnosis."
                        )
                    elif configured_provider == "ollama":
                        diag_result.status_message = (
                            "Local AI diagnosis was not requested (local model opt-in not granted). "
                            "Executed deterministic rule-based diagnosis."
                        )
                    else:
                        diag_result.status_message = (
                            "AI analysis was not requested (external transmission opt-in not granted). "
                            "Executed deterministic rule-based diagnosis."
                        )
                    diag_result.ai_execution_status = "not_requested"
                    diag_result.configuration_instructions = (
                        "To enable AI investigation: check the opt-in box in the upload form to permit analyzing "
                        "tracebacks and static findings with the configured AI provider."
                    )
                    diagnosis_summary = diag_result.model_dump()
                else:
                    if configured_provider == "ollama":
                        provider = get_diagnosis_provider("ollama")
                        diag_result = await provider.diagnose(
                            diag_request, deduped_findings, project_summary, sandbox_path=sandbox_path
                        )
                        diagnosis_summary = diag_result.model_dump()
                    elif configured_provider == "openai":
                        provider = get_diagnosis_provider("openai")
                        diag_result = await provider.diagnose(
                            diag_request, deduped_findings, project_summary, sandbox_path=sandbox_path
                        )
                        diagnosis_summary = diag_result.model_dump()
                    elif configured_provider == "mock":
                        provider = get_diagnosis_provider("mock")
                        diag_result = await provider.diagnose(
                            diag_request, deduped_findings, project_summary, sandbox_path=sandbox_path
                        )
                        diag_result.ai_execution_status = "completed"
                        diagnosis_summary = diag_result.model_dump()
                    else:
                        rule_provider = RuleBasedDiagnosisProvider()
                        diag_result = await rule_provider.diagnose(
                            diag_request, deduped_findings, project_summary, sandbox_path=sandbox_path
                        )
                        diag_result.status_message = (
                            "AI analysis was requested, but no LLM provider is configured on the backend server (LLM_PROVIDER=none). "
                            "Executed deterministic rule-based diagnosis."
                        )
                        diag_result.ai_execution_status = "unavailable"
                        diag_result.configuration_instructions = (
                            "To enable local AI diagnosis: ensure Ollama is running and set LLM_PROVIDER=ollama in backend/.env."
                        )
                        diagnosis_summary = diag_result.model_dump()

            # 15. Tally severities, defect counts, and category statistics
            severity_counts = {
                Severity.ERROR.value: 0,
                Severity.WARNING.value: 0,
                Severity.INFO.value: 0,
                Severity.CONVENTION.value: 0,
            }
            category_counts: Dict[str, int] = {}
            confirmed_defects = 0
            potential_risks = 0

            for f in deduped_findings:
                severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1
                category_counts[f.category] = category_counts.get(f.category, 0) + 1
                if f.finding_type == "potential_risk":
                    potential_risks += 1
                else:
                    confirmed_defects += 1

            execution_time = (time.perf_counter() - start_time) * 1000.0
            clean_name = Path(archive_name).stem

            py_count = len(python_files)
            if py_count == 0:
                py_status = "No Python files present"
            elif len(failed_py_files) == py_count:
                py_status = "Parse failed"
            elif failed_py_files:
                py_status = f"Partially parsed ({py_count - len(failed_py_files)} succeeded, {len(failed_py_files)} failed)"
            elif project_summary.ruff_available and project_summary.ruff_status != "success":
                py_status = f"Partially parsed (AST succeeded, Ruff {project_summary.ruff_status})"
            else:
                py_status = "Fully parsed"

            html_count = len(scanner.html_files)
            if html_count == 0:
                html_status = "No HTML files present"
            elif len(failed_html_files) == html_count:
                html_status = "Parse failed"
            elif failed_html_files:
                html_status = f"Partially parsed ({html_count - len(failed_html_files)} succeeded, {len(failed_html_files)} failed)"
            else:
                html_status = "Parsed (WCAG, forms, tags, viewport)"

            css_count = len(scanner.css_files)
            if css_count == 0:
                css_status = "No CSS files present"
            elif len(failed_css_files) == css_count:
                css_status = "Parse failed"
            elif failed_css_files:
                css_status = f"Partially parsed ({css_count - len(failed_css_files)} succeeded, {len(failed_css_files)} failed)"
            else:
                css_status = "Parsed (overflow, focus, declarations)"

            js_count = len(scanner.js_files)
            if js_count == 0:
                js_status = "No JavaScript/TypeScript files present"
            elif len(failed_js_files) == js_count:
                js_status = "Parse failed"
            elif failed_js_files:
                js_status = f"Partially parsed ({js_count - len(failed_js_files)} succeeded, {len(failed_js_files)} failed)"
            else:
                js_status = "Parsed (security sinks, promises, debugger)"

            file_coverage_breakdown = {
                "python": {
                    "count": py_count,
                    "analyzer": "Python AST" + (" + Ruff" if project_summary.ruff_available else ""),
                    "status": py_status
                },
                "html": {
                    "count": html_count,
                    "analyzer": "HTML Parser (standard library)",
                    "status": html_status
                },
                "css": {
                    "count": css_count,
                    "analyzer": "CSS Tokenizer",
                    "status": css_status
                },
                "javascript_typescript": {
                    "count": js_count,
                    "analyzer": "JS/TS Pattern Scanner",
                    "status": js_status
                },
                "manifests_and_config": {
                    "count": len(scanner.manifest_files),
                    "analyzer": "Manifest & Dependency Inspector",
                    "status": "Parsed (requirements, package.json, tsconfig)"
                },
                "static_assets": {
                    "count": len(scanner.asset_files),
                    "analyzer": "Cross-Reference Tracker",
                    "status": "Indexed on disk (images, fonts, stylesheets)"
                },
                "ignored_or_binary": {
                    "count": project_summary.ignored_files_count,
                    "analyzer": "Excluded",
                    "status": "Skipped for safety/relevance"
                }
            }

            return AnalysisReport(
                project_name=clean_name,
                summary=project_summary,
                findings=deduped_findings,
                findings_count_by_severity=severity_counts,
                diagnosis_summary=diagnosis_summary,
                execution_time_ms=round(execution_time, 2),
                coverage_matrix=coverage_matrix,
                status_statement="Static analysis completed; visual and runtime testing not performed.",
                confirmed_defects_count=confirmed_defects,
                potential_risks_count=potential_risks,
                category_counts=category_counts,
                file_coverage_breakdown=file_coverage_breakdown,
                browser_testing_summary=browser_testing_summary
            )

    def _deduplicate_and_assign_ids(self, raw_findings: List[Finding]) -> List[Finding]:
        """
        Deduplicates identical findings across analyzers and assigns stable finding IDs (FND-001, etc.).
        """
        seen_keys: Set[tuple] = set()
        deduped: List[Finding] = []

        # If both AST and Ruff report a syntax error on same file & line, prioritize AST
        ast_syntax_keys = {
            (f.file_path, f.line) for f in raw_findings if f.source == "ast" and f.severity == Severity.ERROR
        }

        severity_priority = {
            Severity.ERROR: 0,
            Severity.WARNING: 1,
            Severity.CONVENTION: 2,
            Severity.INFO: 3,
        }

        # Sort first to have deterministic order by file, line, column, end_line, end_column, severity, rule, source, component, description, category, finding_type, evidence, suggested_fix
        raw_findings.sort(
            key=lambda x: (
                x.file_path,
                x.line,
                x.column or 0,
                x.end_line or 0,
                x.end_column or 0,
                severity_priority.get(x.severity, 99),
                x.rule,
                x.source,
                x.component or "",
                x.category or "",
                x.finding_type or "",
                x.description.strip(),
                (x.evidence or "").strip(),
                x.suggested_fix or ""
            )
        )

        counter = 1
        for f in raw_findings:
            if f.source == "ruff" and (f.file_path, f.line) in ast_syntax_keys:
                if f.rule.endswith("E999") or f.severity == Severity.ERROR:
                    continue

            # Deduplicate by (file, line, column, end_line, end_column, rule, component, category, severity, finding_type, description) tuple to suppress true duplicates
            # without string delimiter collisions on "::" and preserving distinct categories/types/severities
            dedup_key = (
                f.file_path,
                f.line,
                f.column or 0,
                f.end_line or 0,
                f.end_column or 0,
                f.rule,
                f.component or "",
                f.category,
                f.severity.value,
                f.finding_type,
                f.description.strip(),
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            # Assign stable ID
            f.id = f"FND-{counter:03d}"
            counter += 1
            deduped.append(f)

        return deduped
