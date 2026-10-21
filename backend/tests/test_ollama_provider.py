"""Unit tests for local Ollama diagnosis provider, loopback security, and error fallbacks."""
import json
from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.config import is_loopback_address, settings
from backend.app.main import app
from backend.app.models.diagnosis import DiagnosisRequest
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity
from backend.app.models.summary import ProjectSummary
from backend.app.services.analyzer_coordinator import AnalysisCoordinator
from backend.app.services.diagnosis.ollama_provider import OllamaDiagnosisProvider
from backend.tests.conftest import make_zip


def test_ollama_loopback_endpoint_validation():
    """Verify that only loopback addresses are allowed for zero-cost local inference."""
    # Valid loopback addresses
    assert is_loopback_address("http://127.0.0.1:11434") is True
    assert is_loopback_address("http://127.0.0.1") is True
    assert is_loopback_address("http://localhost:11434") is True
    assert is_loopback_address("http://sub.localhost:11434") is True
    assert is_loopback_address("http://127.0.1.1:11434") is True
    assert is_loopback_address("http://[::1]:11434") is True

    # Invalid / external addresses rejected strictly
    assert is_loopback_address("http://evil.com:11434") is False
    assert is_loopback_address("http://192.168.1.1:11434") is False
    assert is_loopback_address("http://10.0.0.1:11434") is False
    assert is_loopback_address("http://169.254.169.254:11434") is False
    assert is_loopback_address("http://0.0.0.0:11434") is False
    assert is_loopback_address("ftp://127.0.0.1:11434") is False
    assert is_loopback_address("") is False


@pytest.mark.asyncio
async def test_ollama_rejects_non_loopback_endpoint(tmp_path):
    """Verify that an OllamaDiagnosisProvider configured with a non-loopback URL safely rejects it."""
    provider = OllamaDiagnosisProvider(base_url="http://evil-external-host.com:11434")
    assert provider.is_loopback() is False

    req = DiagnosisRequest(error_description="Syntax error")
    summary = ProjectSummary(supported_files=[])
    res = await provider.diagnose(req, [], summary, sandbox_path=tmp_path)

    assert res.is_llm_powered is False
    assert res.ai_execution_status == "failed"
    assert "Security violation" in res.status_message


@pytest.mark.asyncio
async def test_ollama_successful_inference_with_schema_validation(tmp_path):
    """Verify OllamaDiagnosisProvider correctly formats chat request and parses schema."""
    provider = OllamaDiagnosisProvider(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5-coder:1.5b",
        timeout=15.0
    )
    (tmp_path / "app.py").write_text("def run():\n    return 42\n", encoding="utf-8")

    req = DiagnosisRequest(
        error_description="Runtime error in app",
        stack_trace='File "app.py", line 1, in run\n    def run():\nRuntimeError: test fail'
    )
    summary = ProjectSummary(supported_files=["app.py"])

    mock_ollama_content = json.dumps({
        "diagnosis_summary": "Function execution failed due to unhandled condition in run().",
        "investigated_issues": [
            {
                "title": "Unhandled RuntimeError in run()",
                "impact": "Application startup crashes immediately",
                "root_cause": "The run() function encounters an unhandled exception",
                "is_root_cause_confirmed": False,
                "evidence": "def run():",
                "file_path": "app.py",
                "line_start": 1,
                "line_end": 2,
                "connected_entities": [],
                "recommended_fix": "Wrap with try-except or handle the underlying condition",
                "severity": "error",
                "confidence": "high",
                "verification_status": "plausible_hypothesis",
                "reproduction_status": "traceback_correlated",
                "missing_info_or_tests": "Add test_run() unit test"
            }
        ],
        "recommendations": [
            "Check environment initialization before calling run()",
            "Add defensive logging around main entry point"
        ]
    })

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "model": "qwen2.5-coder:1.5b",
        "message": {
            "role": "assistant",
            "content": mock_ollama_content
        },
        "done": True
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        res = await provider.diagnose(req, [], summary, sandbox_path=tmp_path)

        assert res.is_llm_powered is True
        assert res.ai_execution_status == "completed"
        assert "qwen2.5-coder:1.5b" in res.provider
        assert "Local AI diagnosis completed using Ollama" in res.status_message
        assert len(res.investigated_issues) == 1
        assert res.investigated_issues[0].title == "Unhandled RuntimeError in run()"
        assert res.investigated_issues[0].file_path == "app.py"
        assert len(res.recommendations) == 2
        assert all("(Local AI Suggestion)" in rec for rec in res.recommendations)

        # Verify chat payload passed to Ollama
        assert mock_post.called
        call_kwargs = mock_post.call_args[1]
        payload = call_kwargs["json"]
        assert payload["model"] == "qwen2.5-coder:1.5b"
        assert payload["stream"] is False
        assert payload["format"] == "json"
        assert payload["options"]["temperature"] == 0.1


@pytest.mark.asyncio
async def test_ollama_offline_connection_refused_fallback():
    """Verify OllamaDiagnosisProvider falls back cleanly when Ollama is offline."""
    provider = OllamaDiagnosisProvider(base_url="http://127.0.0.1:11434")

    req = DiagnosisRequest(error_description="Crash on boot")
    summary = ProjectSummary(supported_files=[])

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = httpx.ConnectError("Connection refused")

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "unavailable"
        assert "Local Ollama is offline or unreachable" in res.status_message


@pytest.mark.asyncio
async def test_ollama_timeout_fallback():
    """Verify OllamaDiagnosisProvider safely falls back when inference times out."""
    provider = OllamaDiagnosisProvider(base_url="http://127.0.0.1:11434", timeout=5.0)

    req = DiagnosisRequest(error_description="Deadlock")
    summary = ProjectSummary(supported_files=[])

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.side_effect = httpx.TimeoutException("Read timed out")

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "failed"
        assert "Local Ollama inference timed out" in res.status_message


@pytest.mark.asyncio
async def test_ollama_missing_model_404():
    """Verify OllamaDiagnosisProvider handles HTTP 404 (model not pulled in Ollama)."""
    provider = OllamaDiagnosisProvider(model="nonexistent-model:latest")

    req = DiagnosisRequest(error_description="Test")
    summary = ProjectSummary(supported_files=[])

    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_response.text = '{"error":"model \'nonexistent-model:latest\' not found"}'

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "unavailable"
        assert "was not found in local Ollama" in res.status_message
        assert "ollama pull" in res.configuration_instructions


@pytest.mark.asyncio
async def test_ollama_malformed_json_fallback():
    """Verify OllamaDiagnosisProvider safely falls back when model returns non-JSON."""
    provider = OllamaDiagnosisProvider()

    req = DiagnosisRequest(error_description="Test")
    summary = ProjectSummary(supported_files=[])

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "message": {"content": "This is plain English text, not valid JSON!"}
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "failed"
        assert "failed (JSONDecodeError)" in res.status_message


@pytest.mark.asyncio
async def test_ollama_empty_response_fallback():
    """Verify OllamaDiagnosisProvider safely falls back when model returns empty message."""
    provider = OllamaDiagnosisProvider()

    req = DiagnosisRequest(error_description="Test")
    summary = ProjectSummary(supported_files=[])

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "message": {"content": "   "}
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        res = await provider.diagnose(req, [], summary)

        assert res.is_llm_powered is False
        assert res.ai_execution_status == "failed"
        assert "failed (ValueError)" in res.status_message


@pytest.mark.asyncio
async def test_ollama_hallucinated_paths_and_lines_sanitized(tmp_path):
    """Verify that hallucinated paths and out-of-bounds line numbers are cleared."""
    provider = OllamaDiagnosisProvider()
    (tmp_path / "valid.py").write_text("a = 1\nb = 2\n", encoding="utf-8")

    req = DiagnosisRequest(error_description="Crash")
    summary = ProjectSummary(supported_files=["valid.py"])

    mock_ollama_content = json.dumps({
        "diagnosis_summary": "Analysis with hallucinated citations",
        "investigated_issues": [
            {
                "title": "Imaginary bug",
                "impact": "None",
                "root_cause": "Hypothetical issue",
                "is_root_cause_confirmed": False,
                "evidence": "ghost code",
                "file_path": "non_existent_file.py",  # Hallucinated path
                "line_start": 500,                    # Out of bounds
                "line_end": 600,
                "connected_entities": [],
                "recommended_fix": "None",
                "severity": "info",
                "confidence": "low",
                "verification_status": "plausible_hypothesis",
                "reproduction_status": "static_only"
            }
        ],
        "recommendations": []
    })

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "message": {"content": mock_ollama_content}
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        res = await provider.diagnose(req, [], summary, sandbox_path=tmp_path)

        assert res.is_llm_powered is True
        assert len(res.investigated_issues) == 1
        issue = res.investigated_issues[0]
        # Hallucinated path & lines must be sanitized to None
        assert issue.file_path is None
        assert issue.line_start is None
        assert issue.verification_status == "unverified_claim"


@pytest.mark.asyncio
async def test_ollama_check_availability_variants():
    """Verify check_availability() correctly identifies reachable vs model status."""
    provider = OllamaDiagnosisProvider(model="qwen2.5-coder:1.5b")

    # 1. Ollama online and model found
    mock_res_ok = MagicMock()
    mock_res_ok.status_code = 200
    mock_res_ok.json.return_value = {
        "models": [{"name": "qwen2.5-coder:1.5b"}]
    }

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_res_ok
        reachable, model_avail, msg = await provider.check_availability()
        assert reachable is True
        assert model_avail is True
        assert "ready" in msg

    # 2. Ollama online but model missing
    mock_res_missing = MagicMock()
    mock_res_missing.status_code = 200
    mock_res_missing.json.return_value = {
        "models": [{"name": "llama3:latest"}]
    }

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_res_missing
        reachable, model_avail, msg = await provider.check_availability()
        assert reachable is True
        assert model_avail is False
        assert "not installed" in msg

    # 3. Ollama offline
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = httpx.ConnectError("Connection refused")
        reachable, model_avail, msg = await provider.check_availability()
        assert reachable is False
        assert model_avail is False
        assert "Cannot connect" in msg


@pytest.mark.asyncio
async def test_coordinator_ollama_opt_in_gating():
    """Verify AnalysisCoordinator requires consent before invoking local Ollama."""
    coordinator = AnalysisCoordinator()
    zip_bytes = make_zip({"main.py": "def test():\n    return 1\n"})

    with patch.object(settings, "LLM_PROVIDER", "ollama"):
        # Case 1: Consent False (default) -> Ollama NOT called
        report_no_consent = await coordinator.analyze_zip(
            file_bytes=zip_bytes,
            archive_name="test.zip",
            error_description="Some syntax issue",
            external_llm_consent=False
        )
        assert report_no_consent.diagnosis_summary is not None
        assert report_no_consent.diagnosis_summary["is_llm_powered"] is False
        assert report_no_consent.diagnosis_summary["ai_execution_status"] == "not_requested"
        assert "local model opt-in not granted" in report_no_consent.diagnosis_summary["status_message"]

        # Case 2: Consent True -> Ollama provider is called
        with patch("backend.app.services.analyzer_coordinator.get_diagnosis_provider") as mock_get_provider:
            mock_provider = MagicMock()
            mock_provider.diagnose = AsyncMock(return_value=MagicMock(
                model_dump=lambda: {
                    "provider": "ollama (qwen2.5-coder:1.5b)",
                    "is_llm_powered": True,
                    "status_message": "Local AI diagnosis completed using Ollama",
                    "ai_execution_status": "completed",
                    "diagnosis_summary": "Mocked Ollama analysis",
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
            assert report_with_consent.diagnosis_summary["ai_execution_status"] == "completed"
            mock_get_provider.assert_called_with("ollama")


@pytest.mark.asyncio
async def test_api_config_reports_ollama_without_secrets():
    """Verify /api/config safely exposes Ollama configuration and zero secrets."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        with patch.object(settings, "LLM_PROVIDER", "ollama"):
            with patch("backend.app.services.diagnosis.ollama_provider.OllamaDiagnosisProvider.check_availability") as mock_check:
                mock_check.return_value = (True, True, "Ready")
                res = await client.get("/api/config")
                assert res.status_code == 200
                data = res.json()

                assert data["llm_provider_configured"] == "ollama"
                assert data["ollama_endpoint"] == "http://127.0.0.1:11434"
                assert data["ollama_model"] == "qwen2.5-coder:1.5b"
                assert data["ollama_reachable"] is True
                assert data["ollama_model_available"] is True
                assert data["llm_available"] is True

                raw_text = res.text
                assert "api_key" not in raw_text.lower()
                assert "sk-" not in raw_text
                assert "secret" not in raw_text.lower()
