"""Integration tests for FastAPI endpoints."""
import pytest
from httpx import ASGITransport, AsyncClient
from backend.app.main import app
from backend.tests.conftest import make_zip, make_zip_entries



@pytest.mark.asyncio
async def test_health_endpoint():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "healthy"
        assert "ruff" in data
        assert "diagnosis_provider" in data
        assert isinstance(data["diagnosis_provider"]["is_llm_powered"], bool)
        assert "ollama" in data
        assert data["ollama"]["endpoint"] == "http://127.0.0.1:11434"
        assert data["ollama"]["model"] == "qwen2.5-coder:1.5b"


@pytest.mark.asyncio
async def test_config_endpoint():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/config")
        assert res.status_code == 200
        data = res.json()
        assert data["max_upload_size_bytes"] > 0
        assert data["max_file_count"] > 0
        assert ".py" in data["supported_extensions"]


@pytest.mark.asyncio
async def test_analyze_valid_project():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        zip_bytes = make_zip({
            "main.py": "def hello():\n    return 'world'\n",
            "utils.py": "def add(a, b):\n    return a + b\n",
            ".git/HEAD": "ref: refs/heads/main",
            "node_modules/pkg/index.js": "console.log(1);"
        })

        files = {"file": ("project.zip", zip_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 200
        data = res.json()
        assert data["project_name"] == "project"
        summary = data["summary"]
        assert summary["python_files_count"] == 2
        # Ignored files should account for .git and node_modules
        assert summary["ignored_files_count"] >= 2
        assert "main.py" in summary["supported_files"]
        assert "utils.py" in summary["supported_files"]
        assert len(data["findings"]) == 0


@pytest.mark.asyncio
async def test_analyze_syntax_error_with_traceback():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        zip_bytes = make_zip({
            "broken.py": "def calc(a, b)\n    return a + b\n"
        })

        files = {"file": ("broken_proj.zip", zip_bytes, "application/zip")}
        form_data = {
            "error_description": "Failed syntax in broken.py",
            "stack_trace": "  File \"broken.py\", line 1, in <module>\nSyntaxError: expected ':'"
        }

        res = await client.post("/api/analyze", files=files, data=form_data)
        assert res.status_code == 200
        data = res.json()
        assert data["findings_count_by_severity"]["error"] >= 1
        finding = data["findings"][0]
        assert finding["line"] == 1
        assert finding["file_path"] == "broken.py"
        assert "AST/SyntaxError" in finding["rule"]

        # Check diagnosis payload
        diagnosis = data["diagnosis_summary"]
        assert diagnosis is not None
        assert diagnosis["is_llm_powered"] is False
        assert diagnosis["parsed_exception_type"] == "SyntaxError"
        assert len(diagnosis["matched_findings"]) >= 1


@pytest.mark.asyncio
async def test_analyze_reject_path_traversal():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        zip_bytes = make_zip({
            "../../etc/passwd": "secret"
        })
        files = {"file": ("malicious.zip", zip_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        assert "Security violation" in res.json()["detail"]


@pytest.mark.asyncio
async def test_analyze_reject_non_zip():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("test.txt", b"plain text", "text/plain")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400


@pytest.mark.asyncio
async def test_analyze_reject_oversized_upload_413(monkeypatch):
    from backend.app.config import settings
    # Set max upload size to 1024 bytes for test
    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_BYTES", 1024)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        large_bytes = make_zip({f"file_{i}.py": f"x_{i} = {i}\n" for i in range(100)})
        assert len(large_bytes) > 1024
        files = {"file": ("large.zip", large_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 413
        assert "exceeds maximum allowed limit" in res.json()["detail"]


@pytest.mark.asyncio
async def test_analyze_reject_symlink_metadata():
    import io
    import stat
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zi = zipfile.ZipInfo("symlink.py")
        zi.create_system = 3
        zi.external_attr = stat.S_IFLNK << 16
        zf.writestr(zi, "/etc/shadow")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("sym.zip", buf.getvalue(), "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        assert "Symbolic link entry rejected" in res.json()["detail"]


@pytest.mark.asyncio
async def test_analyze_reject_collision_sanitized_error():
    # Archive containing file 'conflict' and child 'conflict/module.py'
    collision_bytes = make_zip({
        "conflict": "file data",
        "conflict/module.py": "x = 10\n"
    })

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("collision.zip", collision_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "collision" in detail.lower()
        # Verify no internal server temp paths or drive letters leaked
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_analyze_reject_duplicate_entries_sanitized_error():
    # Archive containing duplicate file path entries
    dup_bytes = make_zip_entries([
        ("main.py", "print('v1')\n"),
        ("main.py", "print('v2')\n"),
    ])

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("dup.zip", dup_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "duplicate" in detail.lower() or "collision" in detail.lower()
        # Verify sanitized error
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_analyze_reject_case_collision_sanitized_error():
    # Archive containing case-colliding file entries
    case_bytes = make_zip_entries([
        ("Module.py", "x = 1\n"),
        ("module.py", "x = 2\n"),
    ])

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("case.zip", case_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "collision" in detail.lower()
        # Verify sanitized error
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_analyze_reject_reserved_device_sanitized_error():
    # Archive containing Windows reserved device name
    reserved_bytes = make_zip_entries([("CON.py", "print('bad')\n")])

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("con_file.zip", reserved_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "reserved device name" in detail.lower()
        # Verify sanitized error
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_analyze_reject_trailing_dot_sanitized_error():
    # Archive containing trailing dot in filename
    trailing_bytes = make_zip_entries([("file.py.", "x = 1\n")])

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("dot_file.zip", trailing_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "trailing space or period" in detail.lower()
        # Verify sanitized error
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_analyze_reject_unicode_collision_sanitized_error():
    # Archive containing Unicode NFC vs NFD collision
    import unicodedata
    nfc = unicodedata.normalize("NFC", "mod_é.py")
    nfd = unicodedata.normalize("NFD", "mod_é.py")
    uni_bytes = make_zip_entries([(nfc, "a = 1\n"), (nfd, "b = 2\n")])

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        files = {"file": ("uni.zip", uni_bytes, "application/zip")}
        res = await client.post("/api/analyze", files=files)
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "collision" in detail.lower() or "duplicate" in detail.lower()
        # Verify sanitized error
        assert "ai_test_agent" not in detail
        assert "Users" not in detail
        assert "AppData" not in detail


@pytest.mark.asyncio
async def test_cleanup_after_rejected_uploads():
    import os
    import tempfile

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Run traversal attack
        bad_zip = make_zip({"../../secret.txt": "leak"})
        await client.post("/api/analyze", files={"file": ("bad.zip", bad_zip, "application/zip")})

        # Run collision attack
        col_zip = make_zip({"a": "1", "a/b.py": "2"})
        await client.post("/api/analyze", files={"file": ("col.zip", col_zip, "application/zip")})

        # Run duplicate entries attack
        dup_zip = make_zip_entries([("f.py", "1"), ("f.py", "2")])
        await client.post("/api/analyze", files={"file": ("dup.zip", dup_zip, "application/zip")})

        # Run case collision attack
        case_zip = make_zip_entries([("File.py", "1"), ("file.py", "2")])
        await client.post("/api/analyze", files={"file": ("case.zip", case_zip, "application/zip")})

        # Run reserved device attack
        res_zip = make_zip_entries([("CON.py", "1")])
        await client.post("/api/analyze", files={"file": ("res.zip", res_zip, "application/zip")})

        # Run trailing dot attack
        dot_zip = make_zip_entries([("file.py.", "1")])
        await client.post("/api/analyze", files={"file": ("dot.zip", dot_zip, "application/zip")})

    # Check that no temporary sandbox directories leaked in system temp
    temp_dir = tempfile.gettempdir()
    leftovers = [d for d in os.listdir(temp_dir) if d.startswith("ai_test_agent_")]
    assert leftovers == []


