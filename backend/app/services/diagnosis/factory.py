"""Diagnosis provider factory."""
from typing import Optional
from backend.app.config import settings
from backend.app.services.diagnosis.base import DiagnosisProvider
from backend.app.services.diagnosis.rule_based import RuleBasedDiagnosisProvider
from backend.app.services.diagnosis.mock import MockLLMDiagnosisProvider


def get_diagnosis_provider(provider_name: Optional[str] = None) -> DiagnosisProvider:
    """
    Returns the appropriate diagnosis provider based on configuration.
    If no valid LLM provider and credentials are configured, safely defaults
    to the RuleBasedDiagnosisProvider, ensuring no false LLM claims are made.
    """
    prov = (provider_name or settings.LLM_PROVIDER).strip().lower()

    if prov == "mock":
        return MockLLMDiagnosisProvider()

    if prov == "ollama":
        from backend.app.services.diagnosis.ollama_provider import OllamaDiagnosisProvider
        return OllamaDiagnosisProvider()

    if prov == "openai":
        from backend.app.services.diagnosis.openai_provider import OpenAIDiagnosisProvider
        return OpenAIDiagnosisProvider()

    # Default to deterministic rule-based fallback
    return RuleBasedDiagnosisProvider()
