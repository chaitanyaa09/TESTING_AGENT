"""Project summary and report models."""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from backend.app.models.browser_testing import BrowserTestingSummary
from backend.app.models.coverage import CoverageMatrix
from backend.app.models.findings import Finding, Severity


class FileMetadata(BaseModel):
    """Metadata for an individual file in the project."""
    path: str
    size_bytes: int
    is_python: bool
    is_supported: bool
    is_ignored: bool
    ignore_reason: Optional[str] = None


class ProjectInventory(BaseModel):
    """Detailed bounded project inventory for architectural understanding."""
    entry_points: List[str] = Field(default_factory=list, description="Identified entry points (e.g. main.py, app.py, if __name__ == '__main__')")
    framework_indicators: List[str] = Field(default_factory=list, description="Detected frameworks and libraries (FastAPI, Flask, etc.)")
    test_files: List[str] = Field(default_factory=list, description="Detected test suites/files")
    manifest_files: List[str] = Field(default_factory=list, description="Configuration & dependency manifests (requirements.txt, etc.)")
    module_relationships: Dict[str, List[str]] = Field(default_factory=dict, description="Internal module imports map")
    excluded_sensitive_files: List[str] = Field(default_factory=list, description="Sensitive files excluded from LLM context (.env, secrets, tokens)")
    context_truncated: bool = False
    context_size_bytes: int = 0
    discovered_routes: List[str] = Field(default_factory=list, description="Discovered application routes/endpoints")


class ProjectSummary(BaseModel):
    """Overview of extracted and analyzed project files across all supported languages."""
    total_files_extracted: int = 0
    total_size_bytes: int = 0
    python_files_count: int = 0
    html_files_count: int = 0
    css_files_count: int = 0
    js_files_count: int = 0
    json_files_count: int = 0
    manifest_files_count: int = 0
    ignored_files_count: int = 0
    supported_files: List[str] = Field(default_factory=list)
    ignored_files: List[Dict[str, str]] = Field(default_factory=list)
    file_tree: Dict = Field(default_factory=dict)
    ruff_available: bool = False
    ruff_version: Optional[str] = None
    ruff_status: str = "not_run"  # "success", "unavailable", "timeout", "process_error", "invalid_output", "error"
    ruff_error: Optional[str] = None
    inventory: Optional[ProjectInventory] = None
    analyzed_files: List[str] = Field(default_factory=list)
    partially_analyzed_files: List[Dict[str, str]] = Field(default_factory=list)
    ast_analyzed_files: List[str] = Field(default_factory=list)
    unsupported_files: List[Dict[str, str]] = Field(default_factory=list)
    discovered_pages: List[str] = Field(default_factory=list)
    discovered_stylesheets: List[str] = Field(default_factory=list)
    discovered_scripts: List[str] = Field(default_factory=list)
    discovered_assets: List[str] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    """Full analysis report returned to the frontend."""
    project_name: str
    summary: ProjectSummary
    findings: List[Finding] = Field(default_factory=list)
    findings_count_by_severity: Dict[str, int] = Field(
        default_factory=lambda: {
            Severity.ERROR.value: 0,
            Severity.WARNING.value: 0,
            Severity.INFO.value: 0,
            Severity.CONVENTION.value: 0,
        }
    )
    diagnosis_summary: Optional[Dict] = None
    execution_time_ms: float = 0.0
    coverage_matrix: Optional[CoverageMatrix] = None
    status_statement: str = Field(
        "Static analysis completed; visual and runtime testing not performed.",
        description="Non-misleading status statement required in every report"
    )
    confirmed_defects_count: int = 0
    potential_risks_count: int = 0
    category_counts: Dict[str, int] = Field(default_factory=dict)
    unimplemented_capabilities: List[str] = Field(
        default_factory=lambda: [
            "Rendered browser visual inspection: NOT IMPLEMENTED/BLOCKED",
            "Screenshot-based visual interpretation: NOT IMPLEMENTED/BLOCKED",
            "Responsive browser testing: NOT IMPLEMENTED/BLOCKED",
            "Real interaction/end-to-end testing: NOT IMPLEMENTED/BLOCKED",
        ]
    )
    file_coverage_breakdown: Dict[str, Any] = Field(default_factory=dict)
    browser_testing_summary: Optional[BrowserTestingSummary] = None
