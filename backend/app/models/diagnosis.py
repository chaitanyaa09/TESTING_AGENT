"""Diagnosis models for error description and stack trace analysis."""
from typing import List, Optional, Dict
from pydantic import BaseModel, Field
from backend.app.models.findings import Confidence, Finding, Severity


class DiagnosisRequest(BaseModel):
    """Optional diagnosis input submitted by the user."""
    error_description: Optional[str] = Field(
        None,
        description="Natural language error description (e.g. 'App crashed with syntax error in auth module')"
    )
    stack_trace: Optional[str] = Field(
        None,
        description="Raw python stack trace or console output"
    )


class StackFrameInfo(BaseModel):
    """Extracted stack frame from stack trace."""
    file_path: str
    line: int
    function: Optional[str] = None
    code_line: Optional[str] = None


class ConnectedEntity(BaseModel):
    """Related file or function connected to an investigated issue."""
    file_path: str
    symbol_or_function: Optional[str] = None
    reason: str


class InvestigatedIssue(BaseModel):
    """
    Detailed root-cause analysis for a significant issue.
    Strictly grounds claims in uploaded source files and deterministic findings.
    """
    title: str = Field(..., description="What is wrong")
    impact: str = Field(..., description="User or developer impact")
    root_cause: str = Field(..., description="Root-cause explanation or explicitly labelled likely cause")
    is_root_cause_confirmed: bool = Field(False, description="True if verified by AST/Ruff/traceback; False if hypothesis")
    evidence: str = Field(..., description="Supporting evidence grounded in uploaded files or traceback")
    file_path: Optional[str] = Field(None, description="Verified relative file path in project")
    line_start: Optional[int] = Field(None, description="Verified 1-indexed start line")
    line_end: Optional[int] = Field(None, description="Verified 1-indexed end line")
    connected_entities: List[ConnectedEntity] = Field(default_factory=list)
    recommended_fix: str = Field(..., description="Concrete steps or proposed code change")
    severity: Severity = Field(Severity.ERROR)
    confidence: Confidence = Field(Confidence.HIGH)
    verification_status: str = Field("plausible_hypothesis", description="'confirmed_static', 'plausible_hypothesis', 'unverified_claim'")
    reproduction_status: str = Field("static_only", description="'traceback_correlated', 'static_only', 'unreproduced'")
    missing_info_or_tests: Optional[str] = Field(None, description="Missing tests or info needed to confirm the diagnosis")


class DiagnosisResponse(BaseModel):
    """Structured diagnosis result with deep root-cause investigation."""
    provider: str = Field(..., description="Provider name ('rule-based', 'none', 'mock', etc.)")
    is_llm_powered: bool = Field(
        False,
        description="Explicit flag: True only if a real configured LLM performed the diagnosis"
    )
    status_message: str = Field(
        ...,
        description="Factual statement regarding whether an LLM was used or if rule-based fallback ran"
    )
    ai_execution_status: str = Field(
        "completed",
        description="'completed', 'failed', 'unavailable', 'not_requested'"
    )
    parsed_exception_type: Optional[str] = None
    parsed_exception_message: Optional[str] = None
    extracted_frames: List[StackFrameInfo] = Field(default_factory=list)
    matched_findings: List[Finding] = Field(default_factory=list)
    diagnosis_summary: str = Field(..., description="Summary explanation of the error")
    recommendations: List[str] = Field(default_factory=list)
    investigated_issues: List[InvestigatedIssue] = Field(default_factory=list)
    sensitive_files_excluded: List[str] = Field(default_factory=list)
    context_truncated: bool = False
    configuration_instructions: Optional[str] = None

