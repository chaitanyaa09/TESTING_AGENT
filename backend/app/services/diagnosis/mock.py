"""Mock LLM diagnosis provider for testing provider switching."""
from pathlib import Path
from typing import List, Optional
from backend.app.models.diagnosis import DiagnosisRequest, DiagnosisResponse
from backend.app.models.findings import Finding
from backend.app.models.summary import ProjectSummary
from backend.app.services.diagnosis.base import DiagnosisProvider


class MockLLMDiagnosisProvider(DiagnosisProvider):
    """Explicit mock LLM provider used for integration testing provider switching."""

    @property
    def name(self) -> str:
        return "mock-llm"

    @property
    def is_llm_powered(self) -> bool:
        return True

    async def diagnose(
        self,
        request: DiagnosisRequest,
        findings: List[Finding],
        project_summary: ProjectSummary,
        sandbox_path: Optional[Path] = None,
    ) -> DiagnosisResponse:
        return DiagnosisResponse(
            provider=self.name,
            is_llm_powered=True,
            status_message="Simulated LLM provider (Test Mode).",
            ai_execution_status="completed",
            diagnosis_summary="Mock LLM diagnosis: analyzed reported issue against AST syntax tree.",
            recommendations=[
                "Mock suggestion 1: Correct syntax error indicated by AST parser.",
                "Mock suggestion 2: Run pytest to verify behavior."
            ]
        )
