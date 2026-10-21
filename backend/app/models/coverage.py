"""Data models for comprehensive, honest coverage reporting."""
from enum import Enum
from typing import List, Optional, Set, Union
from pydantic import BaseModel, Field


class CoverageStatus(str, Enum):
    TESTED = "Tested"
    PARTIALLY_TESTED = "Partially tested"
    NOT_IMPLEMENTED = "Not implemented"
    NOT_TESTED = "Not tested"
    BLOCKED = "Blocked"
    NOT_APPLICABLE = "Not applicable"


VALID_COVERAGE_STATUSES: Set[Union[CoverageStatus, str]] = set(CoverageStatus) | {s.value for s in CoverageStatus}


class CoverageCategoryItem(BaseModel):
    """Honest evaluation of testing depth and execution reality for a specific category."""
    category_id: str = Field(..., description="Unique category key")
    name: str = Field(..., description="Human-readable category name")
    status: Optional[Union[CoverageStatus, str]] = Field(None, description="Actual execution status")
    exact_checks: List[str] = Field(default_factory=list, description="Concrete checks genuinely executed")
    files_covered: List[str] = Field(default_factory=list, description="Files, pages, or components inspected")
    files_covered_count: int = Field(0, description="Count of covered files/components")
    coverage_denominator: Optional[int] = Field(None, description="Total eligible files/components where measurable")
    coverage_percentage: Optional[float] = Field(None, description="Percentage covered (0-100), if denominator > 0")
    passed_count: int = Field(0, description="Number of passed rule checks")
    failed_count: int = Field(0, description="Number of failed checks (findings)")
    warning_count: int = Field(0, description="Number of warning findings")
    skipped_count: int = Field(0, description="Number of checks skipped")
    unavailable_count: int = Field(0, description="Number of checks unavailable due to missing tools/runtime")
    evidence_locations: List[str] = Field(default_factory=list, description="Sample source locations or evidence references")
    why_skipped_or_blocked: Optional[str] = Field(None, description="Clear, honest reason why checks were skipped or blocked")
    required_capability: Optional[str] = Field(None, description="What tool, environment, or user action is required to enable this")
    limitations_and_confidence: str = Field(..., description="Explicit description of limitations, bounds, and confidence level")


class CoverageMatrix(BaseModel):
    """The comprehensive test coverage matrix required in every report."""
    overall_status_statement: str = Field(
        "Static analysis completed; visual and runtime testing not performed.",
        description="Truthful top-level status summary"
    )
    categories: List[CoverageCategoryItem] = Field(default_factory=list)
    tested_categories_count: int = 0
    partially_tested_categories_count: int = 0
    blocked_or_unimplemented_categories_count: int = 0
    blocked_categories_count: int = 0
    not_implemented_categories_count: int = 0
    not_tested_categories_count: int = 0
    not_applicable_categories_count: int = 0
    total_categories_count: int = 0
    invalid_or_unknown_categories_count: int = 0
    has_status_reconciliation_anomaly: bool = False
    reconciliation_discrepancy_count: int = 0
