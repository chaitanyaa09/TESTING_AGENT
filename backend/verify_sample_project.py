"""End-to-end sample project verification script.
Runs against the real FastAPI ASGI app and validates all returned fields without executing code.
"""
import io
import sys
import tempfile
import zipfile
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import anyio
from httpx import ASGITransport, AsyncClient
from backend.app.main import app


async def run_verification():
    print("[1/5] Verifying /api/health...")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        health_res = await client.get("/api/health")
        assert health_res.status_code == 200, f"Health returned {health_res.status_code}"
        health_data = health_res.json()
        print("  Status:", health_data["status"])
        print("  Ruff:", health_data["ruff"])
        print("  Ollama:", health_data.get("ollama"))
        print("  Diagnosis Provider:", health_data["diagnosis_provider"])
        assert health_data["status"] == "healthy"
        assert "ruff" in health_data
        assert "diagnosis_provider" in health_data
        assert "ollama" in health_data
        assert isinstance(health_data["diagnosis_provider"]["is_llm_powered"], bool)

        print("\n[2/5] Verifying /api/config...")
        config_res = await client.get("/api/config")
        assert config_res.status_code == 200, f"Config returned {config_res.status_code}"
        config_data = config_res.json()
        print("  Max upload:", config_data["max_upload_size_bytes"])
        print("  LLM configured:", config_data["llm_provider_configured"])
        print("  LLM available:", config_data["llm_available"])
        assert config_data["max_upload_size_bytes"] == 26214400
        assert "llm_available" in config_data
        # Ensure no secrets in config response
        raw_config_text = config_res.text
        assert "api_key" not in raw_config_text.lower()
        assert "sk-" not in raw_config_text

        print("\n[3/5] Creating harmless in-memory test ZIP...")
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "service.py",
                "def compute_total(items)\n    return sum(items)\n"
            )
            zf.writestr(
                "utils.py",
                "def helper(val):\n    return val * 2\n"
            )
            zf.writestr(
                "README.txt",
                "Sample project for static analysis verification."
            )
        zip_bytes = zip_buffer.getvalue()
        print(f"  Created ZIP: {len(zip_bytes)} bytes containing service.py (syntax error: missing colon) & utils.py")

        print("\n[4/5] Submitting in-memory ZIP to /api/analyze...")
        files = {"file": ("sample_project.zip", zip_bytes, "application/zip")}
        data = {
            "error_description": "Crash when computing total items in service.py",
            "stack_trace": 'File "service.py", line 1, in compute_total\n    def compute_total(items)\nSyntaxError: expected \':\'',
            "external_llm_consent": "false"
        }

        analyze_res = await client.post("/api/analyze", files=files, data=data)
        assert analyze_res.status_code == 200, f"Analyze failed: {analyze_res.status_code} - {analyze_res.text}"
        report = analyze_res.json()

        print(f"  Project Name: {report['project_name']}")
        print(f"  Execution Time: {report['execution_time_ms']} ms")
        print(f"  Summary Python Files: {report['summary']['python_files_count']}")
        print(f"  Summary Total Extracted: {report['summary']['total_files_extracted']}")
        print(f"  Summary Ruff Status: {report['summary']['ruff_status']}")
        print(f"  Severity Counts: {report['findings_count_by_severity']}")

        # Validate findings
        assert report["project_name"] == "sample_project"
        assert report["summary"]["python_files_count"] == 2
        assert len(report["findings"]) > 0

        syntax_finding = next((f for f in report["findings"] if f["rule"] == "AST/SyntaxError"), None)
        assert syntax_finding is not None, "Missing AST/SyntaxError finding!"
        print("\n[5/5] Validating factual finding fields:")
        print(f"  Rule: {syntax_finding['rule']}")
        print(f"  Source: {syntax_finding['source']}")
        print(f"  Severity: {syntax_finding['severity']}")
        print(f"  File Path: {syntax_finding['file_path']}")
        print(f"  Line: {syntax_finding['line']}, Column: {syntax_finding['column']}")
        print(f"  Description: {syntax_finding['description']}")
        print(f"  Evidence: {syntax_finding['evidence']}")
        print(f"  Suggested Fix: {syntax_finding['suggested_fix']}")
        print(f"  Confidence: {syntax_finding['confidence']}")

        assert syntax_finding["file_path"] == "service.py"
        assert syntax_finding["line"] == 1
        assert syntax_finding["evidence"] == "def compute_total(items)"
        assert "colon" in (syntax_finding["suggested_fix"] or "").lower()

        # Validate diagnosis
        diag = report["diagnosis_summary"]
        assert diag is not None, "Missing diagnosis summary!"
        print("\n  Diagnosis Provider:", diag["provider"])
        print("  Is LLM Powered:", diag["is_llm_powered"])
        print("  Status Message:", diag["status_message"])
        print("  Parsed Exception:", diag["parsed_exception_type"])
        print("  Extracted Frames:", len(diag["extracted_frames"]))
        print("  Matched Findings:", len(diag["matched_findings"]))

        assert diag["is_llm_powered"] is False
        assert diag["parsed_exception_type"] == "SyntaxError"
        assert len(diag["extracted_frames"]) == 1
        assert diag["extracted_frames"][0]["line"] == 1
        assert len(diag["matched_findings"]) >= 1

        # [6/6] Live Ollama Inference Test (if Ollama is running)
        ollama_status = health_data.get("ollama", {})
        if ollama_status.get("reachable") and ollama_status.get("model_available"):
            print("\n[6/6] Executing Live Local Ollama Inference (Zero Cloud Cost)...")
            live_data = {
                "error_description": "Crash when computing total items in service.py",
                "stack_trace": 'File "service.py", line 1, in compute_total\n    def compute_total(items)\nSyntaxError: expected \':\'',
                "external_llm_consent": "true"
            }
            live_res = await client.post("/api/analyze", files={"file": ("sample_project.zip", zip_bytes, "application/zip")}, data=live_data)
            assert live_res.status_code == 200, f"Live analyze failed: {live_res.status_code}"
            live_report = live_res.json()
            live_diag = live_report.get("diagnosis_summary")
            assert live_diag is not None
            print(f"  Live Provider: {live_diag['provider']}")
            print(f"  Live is_llm_powered: {live_diag['is_llm_powered']}")
            print(f"  Live AI Execution Status: {live_diag['ai_execution_status']}")
            print(f"  Live Status Message: {live_diag['status_message']}")
            print(f"  Live Summary: {live_diag['diagnosis_summary']}")
            assert live_diag["is_llm_powered"] is True
            assert live_diag["ai_execution_status"] == "completed"
            assert len(live_diag.get("investigated_issues", [])) >= 1
            print(f"  Investigated Issues Found: {len(live_diag['investigated_issues'])}")
            print(f"  First Issue Title: {live_diag['investigated_issues'][0]['title']}")
            print(f"  First Recommended Fix: {live_diag['investigated_issues'][0]['recommended_fix']}")

        print("\n=== SAMPLE-PROJECT VERIFICATION SUCCEEDED 100% ===")


if __name__ == "__main__":
    anyio.run(run_verification)

