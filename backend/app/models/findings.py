from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    CONVENTION = "convention"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    IGNORED = "ignored"


class FindingType(str, Enum):
    CONFIRMED_DEFECT = "confirmed_defect"
    POTENTIAL_RISK = "potential_risk"


class Finding(BaseModel):
    """
    Standard finding schema across Python, JavaScript, CSS, HTML, and manifest analyzers.
    Strictly factual: never invented; preserves exact line and column numbers.

    Source location conventions:
    - line: 1-indexed starting line number (ge=1).
    - column: 1-indexed starting column offset (ge=1).
    - end_line: 1-indexed ending line number (inclusive, ge=line). None if unbounded.
    - end_column: 1-indexed ending column offset (inclusive, ge=column on same line). None if unbounded.
    - evidence: Bounded source excerpt (<= 400 chars) preserving original text without alteration.
    - severity: Impact level (error, warning, info, convention).
    - confidence: Certainty level (high, medium, low), decoupled from severity.
    - finding_type: Distinction between 'confirmed_defect' (guaranteed issue) and 'potential_risk' (heuristic).
    """
    id: Optional[str] = Field(None, description="Stable unique finding identifier (e.g. 'FND-001')")
    rule: str = Field(..., description="Rule code or category (e.g. 'AST/SyntaxError', 'ruff:E999', 'HTML/MissingAltText')")
    source: str = Field(..., description="Tool or component that generated this finding (e.g. 'ast', 'ruff', 'html_analyzer')")
    category: str = Field("code_quality", description="Finding category: syntax, code_quality, accessibility, visual_risk, security, performance, cross_reference, dependencies")
    finding_type: str = Field("confirmed_defect", description="Distinction: 'confirmed_defect' vs 'potential_risk'")
    severity: Severity = Field(..., description="Severity level")
    file_path: str = Field(..., description="Normalized relative file path inside the project")
    line: int = Field(..., ge=1, description="1-indexed starting line number")
    end_line: Optional[int] = Field(None, ge=1, description="1-indexed ending line number (inclusive)")
    column: Optional[int] = Field(None, ge=1, description="1-indexed starting column offset")
    end_column: Optional[int] = Field(None, ge=1, description="1-indexed ending column offset (inclusive)")
    component: Optional[str] = Field(None, description="Affected component, HTML tag, selector, or symbol")
    user_impact: Optional[str] = Field(None, description="Observable impact on end users")
    why_it_matters: Optional[str] = Field(None, description="Technical rationale for why this is problematic")
    reproduction_steps: Optional[str] = Field(None, description="Concrete steps to observe or reproduce this issue")
    description: str = Field(..., description="Human-readable description of the issue")
    evidence: str = Field(..., description="Exact code snippet or line where the issue occurred")
    confidence: Confidence = Field(Confidence.HIGH, description="Confidence in this finding")
    status: FindingStatus = Field(FindingStatus.OPEN, description="Triage status of the finding")
    suggested_fix: Optional[str] = Field(None, description="Deterministic or tool-suggested fix, if available")
    fix_example: Optional[str] = Field(None, description="Concise example of the recommended fix")
    fix_verified: bool = Field(False, description="Whether the fix was verified against modified code (always False for read-only analysis)")
    related_findings: List[str] = Field(default_factory=list, description="IDs of related findings or duplicates")
