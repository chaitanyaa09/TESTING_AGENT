"""Phase 2 tests: Real LLM provider abstraction, consent gating, schema validation, and error sanitization."""
import json
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.config import settings
from backend.app.main import app
from backend.app.models.diagnosis import DiagnosisRequest
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity
from backend.app.models.summary import ProjectSummary
from backend.app.services.analyzer_coordinator import AnalysisCoordinator
from backend.app.services.diagnosis.factory import get_diagnosis_provider
from backend.app.services.diagnosis.openai_provider import OpenAIDiagnosisProvider
from backend.app.services.diagnosis.rule_based import RuleBasedDiagnosisProvider
from backend.tests.conftest import make_zip


@pytest.mark.asyncio
async def test_openai_provider_unconfigured_fallback():
    """Verify OpenAIDiagnosisProvider falls back to rule-based if API key is missing."""
    provider = OpenAIDiagnosisProvider(api_key="")
    assert provider.is_configured() is False

    req = DiagnosisRequest(
        error_description="Syntax error in calculation",
        stack_trace='File "calc.py", line 4\n    def add(\nSyntaxError: unexpected EOF'
    )
    summary = ProjectSummary(supported_files=["calc.py"])
    res = await provider.diagnose(req, [], summary)

    # Provider property identifies as openai, but is_llm_powered must be False because fallback ran
    assert res.is_llm_powered is False
    assert "no API key was configured" in res.status_message
    assert "calc.py" in str(res.extracted_frames)


@pytest.mark.asyncio
async def test_openai_provider_success_with_schema_validation():
    """Verify OpenAIDiagnosisProvider validates model JSON schema and flags suggestions."""
    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key-not-real", model="gpt-4o-mini")
    assert provider.is_configured() is True

    req = DiagnosisRequest(
        error_description="Syntax error",
        stack_trace='File "calc.py", line 4\n    def add(\nSyntaxError: unexpected EOF'
    )
    finding = Finding(
        rule="AST/SyntaxError",
        source="ast",
        severity=Severity.ERROR,
        file_path="calc.py",
        line=4,
        description="unexpected EOF while parsing",
        evidence="def add(",
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        suggested_fix="Close parentheses and add colon."
    )
    summary = ProjectSummary(supported_files=["calc.py"])

    mock_chat_completion = MagicMock()
    mock_choice = MagicMock()
    mock_choice.message.content = json.dumps({
        "diagnosis_summary": "The function definition is incomplete and missing closing parenthesis.",
        "recommendations": [
            "Complete the function parameter list with '):'",
            "Add a function body or 'pass' statement"
        ]
    })
    mock_chat_completion.choices = [mock_choice]

    with patch("openai.AsyncOpenAI") as mock_openai_cls:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_chat_completion)
        mock_openai_cls.return_value = mock_client

        res = await provider.diagnose(req, [finding], summary)

        assert res.is_llm_powered is True
        assert "gpt-4o-mini" in res.provider
        assert "incomplete and missing closing parenthesis" in res.diagnosis_summary
        assert len(res.recommendations) == 2
        assert all("(AI Suggestion)" in rec for rec in res.recommendations)
        assert len(res.extracted_frames) == 1
        assert res.extracted_frames[0].line == 4


@pytest.mark.asyncio
async def test_openai_provider_api_error_or_timeout_fallback():
    """Verify OpenAIDiagnosisProvider safely falls back when OpenAI raises an exception."""
    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key-not-real")

    req = DiagnosisRequest(
        error_description="Syntax error",
        stack_trace='File "calc.py", line 4\n    def add(\nSyntaxError: unexpected EOF'
    )
    summary = ProjectSummary(supported_files=["calc.py"])

    with patch("openai.AsyncOpenAI") as mock_openai_cls:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(side_effect=TimeoutError("Request timed out"))
        mock_openai_cls.return_value = mock_client

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert "OpenAI diagnosis failed (TimeoutError)" in res.status_message
        assert res.ai_execution_status == "failed"
        assert len(res.extracted_frames) == 1


@pytest.mark.asyncio
async def test_openai_provider_invalid_json_fallback():
    """Verify OpenAIDiagnosisProvider safely falls back if model returns malformed JSON."""
    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key-not-real")

    req = DiagnosisRequest(error_description="Test error", stack_trace="")
    summary = ProjectSummary(supported_files=[])

    mock_chat_completion = MagicMock()
    mock_choice = MagicMock()
    mock_choice.message.content = "Not valid JSON output from model!"
    mock_chat_completion.choices = [mock_choice]

    with patch("openai.AsyncOpenAI") as mock_openai_cls:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_chat_completion)
        mock_openai_cls.return_value = mock_client

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert "OpenAI diagnosis failed (JSONDecodeError)" in res.status_message
        assert res.ai_execution_status == "failed"


@pytest.mark.asyncio
async def test_consent_gating_in_coordinator():
    """
    Verify that when OpenAI is configured on server:
    1. If external_llm_consent is False, external provider is NOT called, and rule-based fallback runs.
    2. If external_llm_consent is True, external provider is invoked.
    """
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({"main.py": "def test():\n    return 1\n"})

    # Temporarily configure LLM_PROVIDER = 'openai'
    with patch.object(settings, "LLM_PROVIDER", "openai"):
        # Case 1: Consent False (default)
        report_no_consent = await coordinator.analyze_zip(
            file_bytes=zip_bytes,
            archive_name="test.zip",
            error_description="Some syntax issue",
            external_llm_consent=False
        )
        assert report_no_consent.diagnosis_summary is not None
        assert report_no_consent.diagnosis_summary["is_llm_powered"] is False
        assert "user consent for external transmission was not granted" in report_no_consent.diagnosis_summary["status_message"]

        # Case 2: Consent True with mocked provider
        with patch("backend.app.services.analyzer_coordinator.get_diagnosis_provider") as mock_get_provider:
            mock_provider = MagicMock()
            mock_provider.diagnose = AsyncMock(return_value=MagicMock(
                model_dump=lambda: {
                    "provider": "openai",
                    "is_llm_powered": True,
                    "status_message": "LLM diagnosis generated with consent",
                    "diagnosis_summary": "Mocked LLM analysis",
                    "recommendations": []
                }
            ))
            mock_get_provider.return_value = mock_provider

            report_with_consent = await coordinator.analyze_zip(
                file_bytes=zip_bytes,
                archive_name="test.zip",
                error_description="Some syntax issue",
                external_llm_consent=True
            )
            assert report_with_consent.diagnosis_summary["is_llm_powered"] is True
            mock_get_provider.assert_called_with("openai")


@pytest.mark.asyncio
async def test_api_config_no_secrets_and_llm_flags():
    """Verify /api/config returns safe operational information and never leaks API keys."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/config")
        assert res.status_code == 200
        data = res.json()

        # Operational info present
        assert "max_upload_size_bytes" in data
        assert "llm_provider_configured" in data
        assert "llm_available" in data
        assert isinstance(data["llm_available"], bool)

        # Check for absolute absence of credentials in response
        raw_text = res.text
        assert "api_key" not in raw_text.lower()
        assert "sk-" not in raw_text


@pytest.mark.asyncio
async def test_api_analyze_with_consent_parameter():
    """Verify /api/analyze endpoint accepts external_llm_consent form field."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        zip_bytes = make_zip({"main.py": "def foo():\n    return 42\n"})
        files = {"file": ("project.zip", zip_bytes, "application/zip")}
        data = {
            "error_description": "General bug",
            "external_llm_consent": "true"
        }

        mock_provider = MagicMock()
        mock_provider.diagnose = AsyncMock(return_value=MagicMock(
            model_dump=lambda: {
                "provider": "ollama (mocked)",
                "is_llm_powered": True,
                "status_message": "LLM diagnosis generated with consent",
                "diagnosis_summary": "Mocked LLM analysis",
                "recommendations": []
            }
        ))
        with patch("backend.app.services.analyzer_coordinator.get_diagnosis_provider", return_value=mock_provider):
            res = await client.post("/api/analyze", files=files, data=data)
            assert res.status_code == 200
            report = res.json()
            assert report["project_name"] == "project"
            assert report["diagnosis_summary"] is not None


@pytest.mark.asyncio
async def test_sensitive_file_exclusion(tmp_path):
    """Verify that sensitive files (.env, secrets) are excluded from context and reported."""
    from backend.app.services.project_inventory import ProjectInventoryBuilder
    
    # Create test directory with sensitive and normal files
    (tmp_path / "main.py").write_text("import utils\nprint(1)", encoding="utf-8")
    (tmp_path / "utils.py").write_text("def helper(): pass", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET_KEY=123456", encoding="utf-8")
    (tmp_path / "production.secret.json").write_text('{"token": "xyz"}', encoding="utf-8")
    (tmp_path / "id_rsa").write_text("-----BEGIN RSA PRIVATE KEY-----", encoding="utf-8")

    builder = ProjectInventoryBuilder(tmp_path)
    py_files = [tmp_path / "main.py", tmp_path / "utils.py"]
    inventory = builder.build_inventory(py_files)

    assert ".env" in inventory.excluded_sensitive_files
    assert "production.secret.json" in inventory.excluded_sensitive_files
    assert "id_rsa" in inventory.excluded_sensitive_files

    # Now verify build_bounded_context NEVER includes them in source excerpts
    context, truncated, total_bytes = builder.build_bounded_context(
        inventory=inventory,
        findings=[],
        extracted_frames=[],
        error_desc="Test crash"
    )

    for excerpt in context["source_excerpts"]:
        assert excerpt["file_path"] != ".env"
        assert "SECRET_KEY" not in excerpt["content"]
        assert "xyz" not in excerpt["content"]
    assert ".env" in context["project_overview"]["excluded_sensitive_files"]


@pytest.mark.asyncio
async def test_invalid_file_paths_and_lines_sanitized(tmp_path):
    """Verify that model hallucinated file paths and out-of-range line numbers are sanitized."""
    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key")
    (tmp_path / "service.py").write_text("line1\nline2\nline3\n", encoding="utf-8")

    clean_p, v_start, v_end, v_status = provider._verify_path_and_lines(
        file_path="imaginary_ghost_file.py",
        line_start=10,
        line_end=15,
        status="plausible_hypothesis",
        supported_files=["service.py"],
        sandbox_path=tmp_path
    )
    # Imaginary path must be cleared and marked unverified
    assert clean_p is None
    assert v_start is None
    assert v_end is None
    assert v_status == "unverified_claim"

    # Out-of-bounds line number on real file
    clean_p2, v_start2, v_end2, v_status2 = provider._verify_path_and_lines(
        file_path="service.py",
        line_start=9999,
        line_end=10000,
        status="plausible_hypothesis",
        supported_files=["service.py"],
        sandbox_path=tmp_path
    )
    assert clean_p2 == "service.py"
    assert v_start2 is None  # Invalid line cleared!
    assert v_end2 is None


@pytest.mark.asyncio
async def test_context_truncation_flag(tmp_path):
    """Verify that context builder sets context_truncated=True when budget is exceeded."""
    from backend.app.services.project_inventory import ProjectInventoryBuilder
    from backend.app.models.summary import ProjectInventory

    # Create a large source file
    large_text = "\n".join(f"x_{i} = {i}" for i in range(1000))
    (tmp_path / "big_module.py").write_text(large_text, encoding="utf-8")

    builder = ProjectInventoryBuilder(tmp_path)
    inventory = ProjectInventory(entry_points=["big_module.py"])

    # Force a very small max_bytes
    context, truncated, total_bytes = builder.build_bounded_context(
        inventory=inventory,
        findings=[],
        extracted_frames=[],
        max_bytes=300
    )
    assert truncated is True
    assert total_bytes <= 1000
    assert context["context_truncated"] is True


@pytest.mark.asyncio
async def test_deep_investigated_issues_structure(tmp_path):
    """Verify OpenAIDiagnosisProvider populates InvestigatedIssue with all required root-cause fields."""
    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key")
    (tmp_path / "auth.py").write_text("def login():\n    return False\n", encoding="utf-8")

    req = DiagnosisRequest(
        error_description="Auth crash",
        stack_trace='File "auth.py", line 1, in login\n    def login():\nRuntimeError: auth failed'
    )
    summary = ProjectSummary(supported_files=["auth.py"])

    mock_chat_completion = MagicMock()
    mock_choice = MagicMock()
    mock_choice.message.content = json.dumps({
        "diagnosis_summary": "Authentication failure due to unhandled state in login function.",
        "investigated_issues": [
            {
                "title": "Auth handler fails",
                "impact": "Users cannot log into the system",
                "root_cause": "The login function returns False unconditionally",
                "is_root_cause_confirmed": False,
                "evidence": "def login(): return False",
                "file_path": "auth.py",
                "line_start": 1,
                "line_end": 2,
                "connected_entities": [{"file_path": "auth.py", "symbol_or_function": "login", "reason": "Originating function"}],
                "recommended_fix": "Implement real credential checking logic",
                "severity": "error",
                "confidence": "high",
                "verification_status": "plausible_hypothesis",
                "reproduction_status": "traceback_correlated",
                "missing_info_or_tests": "Add test_login_success in tests/test_auth.py"
            }
        ],
        "recommendations": ["Implement database credential lookup"]
    })
    mock_chat_completion.choices = [mock_choice]

    with patch("openai.AsyncOpenAI") as mock_openai_cls:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_chat_completion)
        mock_openai_cls.return_value = mock_client

        res = await provider.diagnose(req, [], summary, sandbox_path=tmp_path)

        assert res.is_llm_powered is True
        assert len(res.investigated_issues) == 1
        issue = res.investigated_issues[0]
        assert issue.title == "Auth handler fails"
        assert issue.impact == "Users cannot log into the system"
        assert issue.file_path == "auth.py"
        assert issue.line_start == 1
        assert issue.verification_status == "plausible_hypothesis"
        assert issue.missing_info_or_tests == "Add test_login_success in tests/test_auth.py"


@pytest.mark.asyncio
async def test_openai_provider_connection_error_fallback():
    """Verify that a network connection error sets ai_execution_status='failed'."""
    from openai import APIConnectionError

    provider = OpenAIDiagnosisProvider(api_key="sk-test-mock-key")
    req = DiagnosisRequest(error_description="Network crash")
    summary = ProjectSummary(supported_files=[])

    with patch("openai.AsyncOpenAI") as mock_openai_cls:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(
            side_effect=APIConnectionError(request=MagicMock())
        )
        mock_openai_cls.return_value = mock_client

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "failed"
        assert "OpenAI diagnosis failed (APIConnectionError)" in res.status_message


@pytest.mark.asyncio
async def test_ai_not_requested_status_when_consent_false():
    """Verify that when external_llm_consent is False, status is 'not_requested'."""
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({"main.py": "x = 1\n"})

    report = await coordinator.analyze_zip(
        file_bytes=zip_bytes,
        archive_name="test.zip",
        error_description="Some bug",
        external_llm_consent=False
    )
    assert report.diagnosis_summary is not None
    assert report.diagnosis_summary["ai_execution_status"] == "not_requested"
    assert report.diagnosis_summary["is_llm_powered"] is False


@pytest.mark.asyncio
async def test_ai_unavailable_when_no_provider_configured():
    """Verify that when consent is granted but LLM_PROVIDER is none, status is 'unavailable'."""
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({"main.py": "x = 1\n"})

    with patch.object(settings, "LLM_PROVIDER", "none"):
        report = await coordinator.analyze_zip(
            file_bytes=zip_bytes,
            archive_name="test.zip",
            error_description="Some bug",
            external_llm_consent=True
        )
        assert report.diagnosis_summary is not None
        assert report.diagnosis_summary["ai_execution_status"] == "unavailable"
        assert report.diagnosis_summary["is_llm_powered"] is False
        assert "no LLM provider is configured on the backend server" in report.diagnosis_summary["status_message"]


