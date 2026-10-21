"""Tests for provider-independent diagnosis interface and stack trace correlation."""
import pytest
from backend.app.models.diagnosis import DiagnosisRequest
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity
from backend.app.models.summary import ProjectSummary
from backend.app.services.diagnosis.factory import get_diagnosis_provider
from backend.app.services.diagnosis.mock import MockLLMDiagnosisProvider
from backend.app.services.diagnosis.rule_based import RuleBasedDiagnosisProvider


@pytest.mark.asyncio
async def test_rule_based_provider_not_llm():
    provider = RuleBasedDiagnosisProvider()
    assert provider.name == "rule-based"
    assert provider.is_llm_powered is False


@pytest.mark.asyncio
async def test_diagnosis_empty_input():
    provider = RuleBasedDiagnosisProvider()
    req = DiagnosisRequest(error_description=None, stack_trace=None)
    summary = ProjectSummary()
    res = await provider.diagnose(req, [], summary)

    assert res.provider == "rule-based"
    assert res.is_llm_powered is False
    assert "No error description or stack trace" in res.status_message


@pytest.mark.asyncio
async def test_diagnosis_stack_trace_correlation():
    provider = RuleBasedDiagnosisProvider()
    stack_trace = """Traceback (most recent call last):
  File "C:/projects/myapp/utils.py", line 15, in calculate
    result = 10 / 0
ZeroDivisionError: division by zero
"""
    req = DiagnosisRequest(stack_trace=stack_trace)

    finding = Finding(
        rule="AST/ZeroDivisionWarning",
        source="ast",
        severity=Severity.ERROR,
        file_path="utils.py",
        line=15,
        description="Division by literal zero",
        evidence="result = 10 / 0",
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        suggested_fix="Check denominator is non-zero before division."
    )

    summary = ProjectSummary(supported_files=["utils.py"])
    res = await provider.diagnose(req, [finding], summary)

    assert res.is_llm_powered is False
    assert res.parsed_exception_type == "ZeroDivisionError"
    assert len(res.extracted_frames) == 1
    assert res.extracted_frames[0].line == 15
    assert len(res.matched_findings) == 1
    assert res.matched_findings[0].file_path == "utils.py"
    assert len(res.recommendations) > 0
    assert "No external LLM provider configured" in res.status_message


@pytest.mark.asyncio
async def test_diagnosis_natural_language_matching():
    provider = RuleBasedDiagnosisProvider()
    req = DiagnosisRequest(error_description="The code fails with a missing colon syntax error in main.py")

    finding = Finding(
        rule="AST/SyntaxError",
        source="ast",
        severity=Severity.ERROR,
        file_path="main.py",
        line=1,
        description="SyntaxError: expected ':'",
        evidence="def test()",
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        suggested_fix="Append a missing colon ':'"
    )

    summary = ProjectSummary(supported_files=["main.py"])
    res = await provider.diagnose(req, [finding], summary)

    assert res.is_llm_powered is False
    assert len(res.matched_findings) == 1
    assert "main.py" in res.matched_findings[0].file_path
    assert "Fix AST/SyntaxError" in res.recommendations[0]


def test_provider_factory_switching():
    # Default is rule-based
    provider = get_diagnosis_provider("none")
    assert isinstance(provider, RuleBasedDiagnosisProvider)
    assert provider.is_llm_powered is False

    # Mock mode
    mock_provider = get_diagnosis_provider("mock")
    assert isinstance(mock_provider, MockLLMDiagnosisProvider)
    assert mock_provider.is_llm_powered is True
