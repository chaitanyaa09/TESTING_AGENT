"""Provider-independent diagnosis interface."""
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional
from backend.app.models.diagnosis import DiagnosisRequest, DiagnosisResponse
from backend.app.models.findings import Finding
from backend.app.models.summary import ProjectSummary


class DiagnosisProvider(ABC):
    """Abstract interface for error diagnosis providers."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider identifier."""
        pass

    @property
    @abstractmethod
    def is_llm_powered(self) -> bool:
        """Must return False if no real LLM model was invoked."""
        pass

    @abstractmethod
    async def diagnose(
        self,
        request: DiagnosisRequest,
        findings: List[Finding],
        project_summary: ProjectSummary,
        sandbox_path: Optional[Path] = None,
    ) -> DiagnosisResponse:
        """Analyzes stack trace or error description in context of project findings."""
        pass
