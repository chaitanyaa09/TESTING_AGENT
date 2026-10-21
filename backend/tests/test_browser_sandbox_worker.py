"""Tests for the Phase 2M-B containerized sandbox browser testing worker."""
import asyncio
import json
import os
import stat
import tempfile
import time
from pathlib import Path
import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.config import settings
from backend.app.main import app
from backend.app.models.browser_testing import (
    BrowserCheckResult,
    BrowserTestingConfig,
    BrowserTestingSummary,
    BrowserWorkerStatus,
    CheckStatus,
    ConsoleErrorItem,
    FailedRequestItem,
    SandboxSecurityAudit,
    ScreenshotArtifact,
    STANDARD_VIEWPORTS,
)
from backend.app.services.analyzer_coordinator import AnalysisCoordinator
from backend.app.services.browser_sandbox_worker import (
    BrowserSandboxWorker,
    is_url_permitted,
    validate_artifact_path,
)
from backend.tests.conftest import make_zip

VALID_TEST_DIGEST = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _mock_safe_audit(digest: str = VALID_TEST_DIGEST, digest_type: str = "repo_digest") -> SandboxSecurityAudit:
    verified_ref = (
        f"ai-testing-agent-browser-worker@{digest}"
        if digest_type == "repo_digest"
        else digest
    )
    return SandboxSecurityAudit(
        docker_installed=True,
        docker_daemon_running=True,
        hardened_image_present=True,
        image_digest_verified=True,
        digest_type=digest_type,
        verified_image_ref=verified_ref,
        non_root_user_enforced=True,
        read_only_rootfs_enforced=True,
        dropped_caps_enforced=True,
        no_new_privileges_enforced=True,
        network_disabled_enforced=True,
        resource_limits_enforced=True,
        host_filesystem_isolated=True,
        audit_verdict="READY",
        reasons=[],
    )


class TestURLPermissionFilter:
    """Tests URL validation, structural parsing, and anti-SSRF defenses."""

    def test_permits_legitimate_relative_web_paths(self):
        permitted, _ = is_url_permitted("index.html")
        assert permitted is True
        permitted, _ = is_url_permitted("/pages/about.html")
        assert permitted is True
        permitted, _ = is_url_permitted("./assets/app.js")
        assert permitted is True
        permitted, _ = is_url_permitted("sub/dir/test.htm")
        assert permitted is True

    def test_permits_explicit_loopback_urls(self):
        permitted, _ = is_url_permitted("http://127.0.0.1:8080/index.html")
        assert permitted is True
        permitted, _ = is_url_permitted("http://localhost:3000/")
        assert permitted is True

    def test_rejects_protocol_relative_urls(self):
        # Bypasses that omit scheme but start with //
        permitted, msg = is_url_permitted("//169.254.169.254/latest/meta-data/")
        assert permitted is False
        assert "protocol-relative" in msg or "forbidden" in msg

        permitted, _ = is_url_permitted("//10.0.0.1/admin")
        assert permitted is False

        permitted, _ = is_url_permitted("//evil.com/leak")
        assert permitted is False

    def test_rejects_ambiguous_backslash_and_network_share_paths(self):
        permitted, _ = is_url_permitted("\\\\169.254.169.254\\share")
        assert permitted is False

        permitted, _ = is_url_permitted("/\\169.254.169.254")
        assert permitted is False

        permitted, _ = is_url_permitted("\\/169.254.169.254")
        assert permitted is False

        permitted, _ = is_url_permitted("pages\\test.html")
        assert permitted is False

    def test_blocks_userinfo_in_urls(self):
        permitted, msg = is_url_permitted("http://user:pass@169.254.169.254/")
        assert permitted is False
        assert "userinfo" in msg

        permitted, msg = is_url_permitted("http://admin:secret@127.0.0.1:8000/")
        assert permitted is False
        assert "userinfo" in msg

    def test_blocks_trailing_dots_in_hosts(self):
        permitted, _ = is_url_permitted("http://169.254.169.254./latest/meta-data")
        assert permitted is False

        permitted, _ = is_url_permitted("http://localhost./")
        assert permitted is False

    def test_blocks_ipv4_mapped_ipv6(self):
        permitted, _ = is_url_permitted("http://[::ffff:169.254.169.254]/")
        assert permitted is False

        permitted, _ = is_url_permitted("http://[::ffff:10.0.0.1]/")
        assert permitted is False

    def test_blocks_numeric_integer_and_hex_encoded_ips(self):
        # 169.254.169.254 in decimal integer = 2852039166
        permitted, _ = is_url_permitted("http://2852039166/")
        assert permitted is False

        # 169.254.169.254 in hex = 0xa9fea9fe
        permitted, _ = is_url_permitted("http://0xa9fea9fe/")
        assert permitted is False

    def test_blocks_rfc1918_private_subnets(self):
        permitted, _ = is_url_permitted("http://10.0.0.1/admin")
        assert permitted is False
        permitted, _ = is_url_permitted("http://172.16.0.10:8000/internal")
        assert permitted is False
        permitted, _ = is_url_permitted("http://192.168.1.1/router")
        assert permitted is False

    def test_blocks_external_domains(self):
        permitted, _ = is_url_permitted("https://evil.com/exfiltrate")
        assert permitted is False
        permitted, _ = is_url_permitted("http://google.com")
        assert permitted is False
        permitted, _ = is_url_permitted("http://attacker.local")
        assert permitted is False

    def test_blocks_disallowed_schemes(self):
        permitted, _ = is_url_permitted("javascript:alert(1)")
        assert permitted is False
        permitted, _ = is_url_permitted("file:///etc/passwd")
        assert permitted is False
        permitted, _ = is_url_permitted("data:text/html,<h1>PWNED</h1>")
        assert permitted is False
        permitted, _ = is_url_permitted("blob:http://localhost/test")
        assert permitted is False

    def test_blocks_traversal_in_relative_paths(self):
        permitted, _ = is_url_permitted("../secret.txt")
        assert permitted is False
        permitted, _ = is_url_permitted("foo/../../bar.html")
        assert permitted is False

    def test_blocks_url_encoded_protocol_relative_and_traversal(self):
        permitted, _ = is_url_permitted("%2f%2f169.254.169.254")
        assert permitted is False

        permitted, _ = is_url_permitted("%2e%2e/secret.txt")
        assert permitted is False

        permitted, _ = is_url_permitted("pages%5ctest.html")
        assert permitted is False

        permitted, _ = is_url_permitted("test\x00.html")
        assert permitted is False

        permitted, _ = is_url_permitted("test%00.html")
        assert permitted is False

    def test_blocks_deeply_percent_encoded_and_nested_urls(self):
        # Quadruple percent-encoded protocol-relative URL
        permitted, msg = is_url_permitted("%2525252f%2525252f169.254.169.254")
        assert permitted is False
        assert any(w in msg.lower() for w in ("protocol-relative", "forbidden", "nested", "excessive", "scheme"))

        # Quintuple percent-encoded protocol-relative URL
        permitted, msg = is_url_permitted("%252525252f%252525252f169.254.169.254")
        assert permitted is False

        # 10 levels of nested encoding (must fail closed before or on iteration bound)
        nested_ten = "//169.254.169.254"
        for _ in range(10):
            import urllib.parse
            nested_ten = urllib.parse.quote(nested_ten, safe="")
        permitted, msg = is_url_permitted(nested_ten)
        assert permitted is False
        assert any(w in msg.lower() for w in ("nested", "excessive", "encoded", "residual", "protocol-relative"))

        # Consecutive / malformed percent signs
        permitted, msg = is_url_permitted("%%%%//169.254.169.254")
        assert permitted is False

        # Encoded backslash combinations
        permitted, msg = is_url_permitted("%25255c%25255c169.254.169.254")
        assert permitted is False

        permitted, msg = is_url_permitted("%252f%255c169.254.169.254")
        assert permitted is False

        # Encoded traversal paths
        permitted, msg = is_url_permitted("%252e%252e%252fetc%252fpasswd")
        assert permitted is False

        permitted, msg = is_url_permitted("static/%252e%252e/config.json")
        assert permitted is False

    def test_permits_legitimate_encoded_query_strings(self):
        # Legitimate query parameters containing percent-encoded values
        permitted, _ = is_url_permitted("index.html?search=hello%20world")
        assert permitted is True

        permitted, _ = is_url_permitted("index.html?page=1&query=test%26more")
        assert permitted is True

        permitted, _ = is_url_permitted("/app.html?tag=alpha%2Bbeta")
        assert permitted is True

    def test_blocks_path_traversal_on_loopback_urls(self):
        permitted, _ = is_url_permitted("http://127.0.0.1:8080/../../etc/passwd")
        assert permitted is False

        permitted, _ = is_url_permitted("http://localhost:3000/%2e%2e/%2e%2e/secret")
        assert permitted is False

    def test_blocks_dangerous_service_ports_on_loopback(self):
        # Docker API
        permitted, _ = is_url_permitted("http://127.0.0.1:2375/v1.24/containers/json")
        assert permitted is False

        # Ollama API
        permitted, _ = is_url_permitted("http://127.0.0.1:11434/api/tags")
        assert permitted is False

        # Redis
        permitted, _ = is_url_permitted("http://localhost:6379/")
        assert permitted is False

        # SSH
        permitted, _ = is_url_permitted("http://localhost:22/")
        assert permitted is False


class TestArtifactPathValidation:
    """Tests file artifact path traversal and symlink defenses."""

    def test_permits_clean_relative_paths(self, tmp_path):
        valid, candidate, _ = validate_artifact_path("screenshot_mobile.png", tmp_path)
        assert valid is True
        assert candidate is not None
        assert str(candidate).startswith(str(tmp_path.resolve()))

        valid, candidate, _ = validate_artifact_path("screenshots/desktop.png", tmp_path)
        assert valid is True

        valid, candidate, _ = validate_artifact_path("subdir/test.json", tmp_path)
        assert valid is True

    def test_blocks_path_traversal_attempts(self, tmp_path):
        valid, _, _ = validate_artifact_path("../secret.txt", tmp_path)
        assert valid is False

        valid, _, _ = validate_artifact_path("screenshots/../../etc/passwd", tmp_path)
        assert valid is False

        valid, _, _ = validate_artifact_path("..\\windows\\system32", tmp_path)
        assert valid is False

    def test_blocks_absolute_paths_escaping_target(self, tmp_path):
        valid, _, _ = validate_artifact_path("C:\\Windows\\System32\\cmd.exe", tmp_path)
        assert valid is False

        valid, _, _ = validate_artifact_path("/etc/shadow", tmp_path)
        assert valid is False

    def test_rejects_symlinks_inside_output_directory(self, tmp_path):
        target_file = tmp_path / "real.png"
        target_file.write_bytes(b"dummy")

        symlink_file = tmp_path / "link.png"
        try:
            symlink_file.symlink_to(target_file)
            valid, _, msg = validate_artifact_path("link.png", tmp_path)
            assert valid is False
            assert "symbolic link" in msg.lower()
        except OSError:
            # On Windows without developer mode/privileges, symlink creation may raise OSError
            pytest.skip("Symlink creation not supported without elevated privileges on this Windows environment")

    def test_blocks_nul_bytes_and_control_chars_in_artifact_path(self, tmp_path):
        valid, _, _ = validate_artifact_path("screenshot\x00.png", tmp_path)
        assert valid is False

        valid, _, _ = validate_artifact_path("screenshot%00.png", tmp_path)
        assert valid is False

        valid, _, _ = validate_artifact_path("\x1b[31minvalid.png", tmp_path)
        assert valid is False


class TestBoundedOutputIngestion:
    """Tests bounded reading and validation of container worker results."""

    @pytest.mark.asyncio
    async def test_rejects_oversized_results_json(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())
        output_dir = tmp_path / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        results_file = output_dir / "results.json"

        # Create results.json larger than MAX_BROWSER_RESULTS_JSON_BYTES
        monkeypatch.setattr(settings, "MAX_BROWSER_RESULTS_JSON_BYTES", 1024)  # 1 KB limit for test
        results_file.write_text("x" * 2048)

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                pass

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeProc:
            returncode = 0
            async def communicate(self):
                return b"", b""

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return FakeProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert summary.status == BrowserWorkerStatus.FAILED
        assert "exceeds limit" in summary.status_message.lower()

    @pytest.mark.asyncio
    async def test_filters_traversal_and_verifies_screenshots_on_disk(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())
        output_dir = tmp_path / "output"
        output_dir.mkdir(parents=True, exist_ok=True)

        # Create valid screenshot
        valid_img = output_dir / "valid.png"
        valid_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 50)

        # Write results.json containing valid and malicious entries
        results_data = {
            "status": "completed",
            "status_message": "Done",
            "status_statement": "Done",
            "screenshots": [
                {
                    "page_path": "index.html",
                    "viewport_name": "desktop",
                    "width": 1280,
                    "height": 800,
                    "relative_image_path": "valid.png",
                    "file_size_bytes": 100  # Will be corrected to actual disk size
                },
                {
                    "page_path": "index.html",
                    "viewport_name": "desktop",
                    "width": 1280,
                    "height": 800,
                    "relative_image_path": "../../secret.png",
                    "file_size_bytes": 100
                },
                {
                    "page_path": "index.html",
                    "viewport_name": "desktop",
                    "width": 1280,
                    "height": 800,
                    "relative_image_path": "nonexistent.png",
                    "file_size_bytes": 100
                }
            ]
        }

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                pass

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())
        results_file = output_dir / "results.json"
        results_file.write_text(json.dumps(results_data))

        class FakeProc:
            returncode = 0
            async def communicate(self):
                return b"", b""

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return FakeProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert summary.status == BrowserWorkerStatus.COMPLETED
        # Only valid.png should be accepted; traversal and nonexistent entries filtered
        assert len(summary.screenshots) == 1
        assert summary.screenshots[0].relative_image_path == "valid.png"
        assert summary.screenshots[0].file_size_bytes == valid_img.stat().st_size

    @pytest.mark.asyncio
    async def test_rejects_symlink_results_json(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())
        output_dir = tmp_path / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        results_file = output_dir / "results.json"
        results_file.write_text('{"status": "completed"}')

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                pass

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeProc:
            returncode = 0
            async def communicate(self):
                return b"", b""

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return FakeProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        # Mock is_symlink on the results_file path to return True
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda self: True if self.name == "results.json" else orig_is_symlink(self))

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert summary.status == BrowserWorkerStatus.FAILED
        assert "symbolic link" in summary.status_message.lower() or "symlink" in summary.status_statement.lower()

    @pytest.mark.asyncio
    async def test_rejects_non_regular_results_json(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())
        output_dir = tmp_path / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        results_file = output_dir / "results.json"
        results_file.write_text('{"status": "completed"}')

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                pass

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeProc:
            returncode = 0
            async def communicate(self):
                return b"", b""

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return FakeProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        # Mock os.fstat to pretend the file descriptor is not a regular file (e.g. FIFO or character device)
        class FakeStat:
            st_mode = stat.S_IFIFO | 0o644
            st_size = 20

        monkeypatch.setattr(os, "fstat", lambda fd: FakeStat())

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert summary.status == BrowserWorkerStatus.FAILED
        assert "regular file" in summary.status_message.lower()


class TestMockSimulationSeamAndProvenance:
    """Tests the safe mock simulation seam, gating, and provenance markers."""

    @pytest.mark.asyncio
    async def test_mock_simulation_rejected_when_setting_disabled(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker()
        monkeypatch.setattr(settings, "ALLOW_BROWSER_WORKER_SIMULATION", False)

        html_file = tmp_path / "index.html"
        html_file.write_text("<!DOCTYPE html><html><body>Test</body></html>")

        summary = await worker.evaluate_and_run(
            sandbox_path=tmp_path,
            discovered_html_files=[html_file],
            simulate_mock_for_test=True
        )

        assert summary.status == BrowserWorkerStatus.BLOCKED
        assert summary.is_simulated is False
        assert "simulation is disabled" in summary.status_message.lower()

    @pytest.mark.asyncio
    async def test_mock_simulation_allowed_when_setting_enabled(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker()
        monkeypatch.setattr(settings, "ALLOW_BROWSER_WORKER_SIMULATION", True)

        html_file = tmp_path / "index.html"
        html_file.write_text("<!DOCTYPE html><html><head><title>Test</title></head><body><h1>Hi</h1></body></html>")

        summary = await worker.evaluate_and_run(
            sandbox_path=tmp_path,
            discovered_html_files=[html_file],
            simulate_mock_for_test=True
        )

        assert summary.status == BrowserWorkerStatus.COMPLETED
        assert summary.is_simulated is True
        assert summary.is_sandboxed is False
        assert summary.worker_type == "mock_sandbox_simulation"
        assert len(summary.screenshots) == len(STANDARD_VIEWPORTS)

        for s in summary.screenshots:
            assert s.is_synthetic is True
            assert "synthetic" in s.relative_image_path


class TestDockerPreflightTrustAndLifecycle:
    """Tests Docker preflight trust boundaries, TTL caching, and container cleanup."""

    def test_preflight_fails_closed_when_daemon_offline(self):
        worker = BrowserSandboxWorker()
        audit = worker.get_security_audit()

        if not audit.docker_daemon_running:
            assert worker.is_available() is False
            status, reason = worker.get_status_description()
            assert status == BrowserWorkerStatus.BLOCKED
            assert audit.audit_verdict == "BLOCKED"

    def test_preflight_marks_unverified_when_image_digest_unpinned(self, monkeypatch):
        worker = BrowserSandboxWorker()
        monkeypatch.setattr(settings, "BROWSER_WORKER_IMAGE_DIGEST", None)

        # Mock docker CLI and Daemon as running, but image digest not pinned
        audit = worker._perform_host_security_audit()
        if audit.hardened_image_present:
            assert audit.image_digest_verified is False
            assert audit.audit_verdict in ("UNVERIFIED", "BLOCKED")

    def test_status_description_and_info_contract(self):
        worker = BrowserSandboxWorker()
        info = worker.get_status_info()

        assert "status" in info
        assert "available" in info
        assert "reason" in info
        assert "security_status" in info
        assert "audit" in info
        assert info["status"] in ("blocked", "ready", "unavailable", "disabled")

    def test_command_construction_enforces_all_isolation_flags(self, tmp_path):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        cmd = worker._build_container_run_command(tmp_path, tmp_path, "ai-test-worker-123")
        cmd_str = " ".join(cmd)

        assert "--network=none" in cmd_str
        assert "--read-only" in cmd_str
        assert "--cap-drop=ALL" in cmd_str
        assert "--security-opt=no-new-privileges" in cmd_str
        assert "--user=1000:1000" in cmd_str
        assert "--memory=512m" in cmd_str
        assert "--cpus=1.0" in cmd_str
        assert "--pids-limit=64" in cmd_str
        assert "--tmpfs /tmp:rw,noexec,nosuid,size=64m" in cmd_str
        assert "--name ai-test-worker-123" in cmd_str
        assert ":ro" in cmd_str
        assert f"ai-testing-agent-browser-worker@{VALID_TEST_DIGEST}" in cmd_str
        assert ":local" not in cmd_str

    def test_command_construction_fails_closed_when_digest_missing_or_invalid(self, tmp_path):
        # Digest missing (None)
        worker_none = BrowserSandboxWorker(expected_digest=None)
        with pytest.raises(ValueError, match="SHA-256"):
            worker_none._build_container_run_command(tmp_path, tmp_path, "worker-test")

        # Digest invalid format (not 64 hex characters)
        worker_short = BrowserSandboxWorker(expected_digest="sha256:short")
        with pytest.raises(ValueError, match="SHA-256"):
            worker_short._build_container_run_command(tmp_path, tmp_path, "worker-test")

        # Mutable tag instead of digest
        worker_tag = BrowserSandboxWorker(expected_digest="latest")
        with pytest.raises(ValueError, match="SHA-256"):
            worker_tag._build_container_run_command(tmp_path, tmp_path, "worker-test")

    @pytest.mark.asyncio
    async def test_real_worker_aborts_when_preflight_or_digest_unverified(self, tmp_path):
        # 1. Unpinned / missing digest
        worker_no_digest = BrowserSandboxWorker(expected_digest=None)
        summary = await worker_no_digest._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )
        assert summary.status == BrowserWorkerStatus.BLOCKED
        assert "container execution blocked" in summary.status_message.lower()

        # 2. Host security audit unverified / daemon offline
        worker_blocked_audit = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        summary2 = await worker_blocked_audit._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )
        assert summary2.status == BrowserWorkerStatus.BLOCKED

    def test_image_digest_requires_exact_sha256_pattern_and_rejects_substring(self, monkeypatch):
        # 1. Invalid short prefix must be rejected
        worker_short = BrowserSandboxWorker(expected_digest="sha256:abc")
        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": ["ai-worker@sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"],
            "Id": "sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        }])

        import subprocess
        def fake_run(cmd, *args, **kwargs):
            class Res:
                returncode = 0
                stdout = fake_stdout
                stderr = ""
            if cmd[:2] == ["docker", "--version"]:
                return Res()
            if cmd[:2] == ["docker", "info"]:
                return Res()
            if cmd[:3] == ["docker", "image", "inspect"]:
                return Res()
            return Res()

        monkeypatch.setattr(subprocess, "run", fake_run)

        audit_short = worker_short._perform_host_security_audit()
        assert audit_short.image_digest_verified is False
        assert any("format" in r.lower() for r in audit_short.reasons)

        # 2. Exact valid 64-hex digest must be verified
        valid_digest = "sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        worker_valid = BrowserSandboxWorker(expected_digest=valid_digest)
        audit_valid = worker_valid._perform_host_security_audit()
        assert audit_valid.image_digest_verified is True
        assert audit_valid.audit_verdict == "READY"

    @pytest.mark.asyncio
    async def test_timeout_kills_host_subprocess_and_cleans_container(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())
        killed_host_proc = False
        container_rm_called = False

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                pass

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeHangingProc:
            returncode = None
            def kill(self):
                nonlocal killed_host_proc
                killed_host_proc = True
            async def wait(self):
                return 0
            async def communicate(self):
                raise asyncio.TimeoutError()

        class FakeRmProc:
            async def wait(self):
                return 0

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            nonlocal container_rm_called
            if cmd[:3] == ("docker", "rm", "-f"):
                container_rm_called = True
                return FakeRmProc()
            return FakeHangingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(timeout_seconds=5.0),
            start_time=time.perf_counter()
        )

        assert summary.status == BrowserWorkerStatus.TIMEOUT
        assert killed_host_proc is True
        assert container_rm_called is True

    @pytest.mark.asyncio
    async def test_cleanup_is_shielded_and_bounded_against_hanging_docker(self, monkeypatch):
        worker = BrowserSandboxWorker()
        killed = False

        class FakeProc:
            returncode = None
            def kill(self):
                nonlocal killed
                killed = True
            async def wait(self):
                return 0

        class HangingRmProc:
            async def wait(self):
                await asyncio.sleep(100.0)

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return HangingRmProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        start_t = time.perf_counter()
        # Bound to 5 seconds by internal asyncio.wait_for
        await worker._cleanup_container_and_proc(FakeProc(), "test-container")
        elapsed = time.perf_counter() - start_t

        assert killed is True
        assert elapsed < 6.0

    @pytest.mark.asyncio
    async def test_cleanup_handles_process_lookup_error(self, monkeypatch):
        worker = BrowserSandboxWorker()

        class DeadProc:
            returncode = None
            def kill(self):
                raise ProcessLookupError("No such process")
            async def wait(self):
                return 0

        class FakeRmProc:
            async def wait(self):
                return 0

        monkeypatch.setattr(asyncio, "create_subprocess_exec", lambda *a, **kw: FakeRmProc())

        # Cleanup must safely swallow ProcessLookupError and complete without crashing
        await worker._cleanup_container_and_proc(DeadProc(), "test-container")

    def test_repo_manifest_digest_verified_and_invoked_consistently(self, tmp_path, monkeypatch):
        repo_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        worker = BrowserSandboxWorker(image_name="ai-testing-worker:latest", expected_digest=repo_digest)

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"ai-testing-worker@{repo_digest}"],
            "Id": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        }])

        import subprocess
        def fake_run(cmd, *args, **kwargs):
            class Res:
                returncode = 0
                stdout = fake_stdout
                stderr = ""
            return Res()

        monkeypatch.setattr(subprocess, "run", fake_run)

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is True
        assert audit.digest_type == "repo_digest"
        assert audit.verified_image_ref == f"ai-testing-worker@{repo_digest}"

        cmd = worker._build_container_run_command(tmp_path, tmp_path, "c-repo", verified_image_ref=audit.verified_image_ref)
        cmd_str = " ".join(cmd)
        assert f"ai-testing-worker@{repo_digest}" in cmd_str
        assert ":latest" not in cmd_str

    def test_image_config_id_never_treated_as_repo_digest(self, tmp_path, monkeypatch):
        config_id = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        worker = BrowserSandboxWorker(image_name="ai-testing-worker:local", expected_digest=config_id)

        # Local build: RepoDigests is empty
        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [],
            "Id": config_id
        }])

        import subprocess
        def fake_run(cmd, *args, **kwargs):
            class Res:
                returncode = 0
                stdout = fake_stdout
                stderr = ""
            return Res()

        monkeypatch.setattr(subprocess, "run", fake_run)

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is True
        assert audit.digest_type == "image_id"
        assert audit.verified_image_ref == config_id

        cmd = worker._build_container_run_command(tmp_path, tmp_path, "c-img-id", verified_image_ref=audit.verified_image_ref)
        cmd_str = " ".join(cmd)
        # Must invoke by raw image ID, NOT by repo@digest
        assert config_id in cmd_str
        assert "@" not in cmd_str
        assert f"ai-testing-worker@{config_id}" not in cmd_str

    def test_missing_or_mismatched_identity_fails_closed(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(
            image_name="ai-testing-worker:latest",
            expected_digest="sha256:9999999999999999999999999999999999999999999999999999999999999999"
        )

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": ["ai-testing-worker@sha256:1111111111111111111111111111111111111111111111111111111111111111"],
            "Id": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None
        assert audit.is_safe_to_execute() is False
        assert audit.audit_verdict != "READY"

    def test_mutable_tag_fallback_is_rejected(self, tmp_path):
        worker = BrowserSandboxWorker(image_name="ai-testing-worker:latest", expected_digest=VALID_TEST_DIGEST)
        with pytest.raises(ValueError, match="mutable tag"):
            worker._build_container_run_command(
                tmp_path, tmp_path, "c-fail",
                verified_image_ref="ai-testing-worker:latest"
            )

    def test_preflight_identity_and_invocation_identity_cannot_silently_diverge(self, tmp_path):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        worker._verified_image_ref = f"ai-testing-worker@{VALID_TEST_DIGEST}"

        divergent_digest = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
        with pytest.raises(ValueError, match="diverged|bind"):
            worker._build_container_run_command(
                tmp_path, tmp_path, "c-diverge",
                verified_image_ref=f"ai-testing-worker@{divergent_digest}"
            )

    def test_image_ref_with_registry_port_and_tag_parsed_without_splitting_port(self, tmp_path, monkeypatch):
        repo_digest = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
        image_name = "registry.internal:5000/testing/worker:v1.2"
        worker = BrowserSandboxWorker(image_name=image_name, expected_digest=repo_digest)

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"registry.internal:5000/testing/worker@{repo_digest}"],
            "Id": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
        }])

        import subprocess
        def fake_run(cmd, *args, **kwargs):
            class Res:
                returncode = 0
                stdout = fake_stdout
                stderr = ""
            return Res()

        monkeypatch.setattr(subprocess, "run", fake_run)

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is True
        assert audit.digest_type == "repo_digest"
        assert audit.verified_image_ref == f"registry.internal:5000/testing/worker@{repo_digest}"

        cmd = worker._build_container_run_command(tmp_path, tmp_path, "c-port", verified_image_ref=audit.verified_image_ref)
        cmd_str = " ".join(cmd)
        assert f"registry.internal:5000/testing/worker@{repo_digest}" in cmd_str
        assert "registry.internal@" not in cmd_str
        assert ":v1.2" not in cmd_str

    def test_wrong_repository_with_matching_digest_is_rejected(self, monkeypatch):
        digest = "sha256:6666666666666666666666666666666666666666666666666666666666666666"
        worker = BrowserSandboxWorker(image_name="safe-org/worker:v1", expected_digest=digest)

        # The digest matches, but the RepoDigest entry belongs to a completely different repository
        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"attacker-org/evil-worker@{digest}"],
            "Id": "sha256:7777777777777777777777777777777777777777777777777777777777777777"
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None
        assert audit.is_safe_to_execute() is False
        assert any("Security violation" in r and "attacker-org/evil-worker" in r for r in audit.reasons)

    def test_multiple_repo_digests_matches_exact_target_repository(self, monkeypatch):
        digest = "sha256:8888888888888888888888888888888888888888888888888888888888888888"
        worker = BrowserSandboxWorker(image_name="my-company.net:8443/app/worker:prod", expected_digest=digest)

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [
                "docker.io/library/ubuntu@sha256:0000000000000000000000000000000000000000000000000000000000000000",
                f"my-company.net:8443/app/worker@{digest}",
                "unrelated-registry.io/other@sha256:1111111111111111111111111111111111111111111111111111111111111111"
            ],
            "Id": "sha256:9999999999999999999999999999999999999999999999999999999999999999"
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is True
        assert audit.digest_type == "repo_digest"
        assert audit.verified_image_ref == f"my-company.net:8443/app/worker@{digest}"

    def test_substring_digest_match_is_strictly_rejected(self, monkeypatch):
        # 64 hex characters
        digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        worker = BrowserSandboxWorker(image_name="my-worker:latest", expected_digest=digest)

        # 65 hex characters (starts with digest but has extra char)
        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"my-worker@{digest}f"],
            "Id": f"{digest}f"
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None

    def test_explicit_digest_type_repo_digest_rejects_image_id(self, monkeypatch):
        config_id = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        worker = BrowserSandboxWorker(
            image_name="my-worker:local",
            expected_digest=config_id,
            expected_digest_type="repo_digest"
        )

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [],
            "Id": config_id
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None
        assert any("contract violation" in r.lower() for r in audit.reasons)

    def test_explicit_digest_type_image_id_rejects_repo_digest(self, monkeypatch):
        repo_digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        worker = BrowserSandboxWorker(
            image_name="my-worker:latest",
            expected_digest=repo_digest,
            expected_digest_type="image_id"
        )

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"my-worker@{repo_digest}"],
            "Id": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None
        assert any("contract violation" in r.lower() for r in audit.reasons)

    def test_command_construction_rejects_divergent_repository_in_pinned_image(self, tmp_path):
        worker = BrowserSandboxWorker(image_name="my-org/worker:latest", expected_digest=VALID_TEST_DIGEST)
        with pytest.raises(ValueError, match="repository .* does not match"):
            worker._build_container_run_command(
                tmp_path, tmp_path, "c-wrong-repo",
                verified_image_ref=f"other-org/worker@{VALID_TEST_DIGEST}"
            )

    @pytest.mark.asyncio
    async def test_cancellation_during_cleanup_preserves_cancellation_and_completes_teardown(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        events = []

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                events.append("job_dir_cleaned")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeHangingProc:
            returncode = None
            def kill(self):
                events.append("host_proc_killed")
            async def wait(self):
                return 0
            async def communicate(self):
                raise asyncio.CancelledError()

        class FakeRmProc:
            async def wait(self):
                # Small yield to allow cancellation to hit cleanup wait
                await asyncio.sleep(0.05)
                events.append("docker_rm_finished")
                return 0

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                events.append("docker_rm_started")
                return FakeRmProc()
            return FakeHangingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        async def run_worker_task():
            await worker._execute_real_container_worker(
                sandbox_path=tmp_path,
                config=BrowserTestingConfig(),
                start_time=time.perf_counter()
            )

        task = asyncio.create_task(run_worker_task())
        await asyncio.sleep(0.01)
        # Cancel the task while in progress
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        # Confirm teardown completed before job_dir was cleaned
        assert "docker_rm_finished" in events
        assert "job_dir_cleaned" in events
        assert events.index("docker_rm_finished") < events.index("job_dir_cleaned")

    @pytest.mark.asyncio
    async def test_repeated_cancellation_handled_without_abandoning_cleanup(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        events = []

        class FakeJobDir:
            name = str(tmp_path)
            def cleanup(self):
                events.append("job_dir_cleaned")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: FakeJobDir())

        class FakeHangingProc:
            returncode = None
            def kill(self):
                events.append("host_proc_killed")
            async def wait(self):
                return 0
            async def communicate(self):
                await asyncio.sleep(0.01)
                raise asyncio.CancelledError()

        class FakeRmProc:
            async def wait(self):
                # Simulates container removal duration
                for _ in range(4):
                    await asyncio.sleep(0.02)
                events.append("docker_rm_finished")
                return 0

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                return FakeRmProc()
            return FakeHangingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        task = asyncio.create_task(worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        ))

        # Deliver repeated cancellations
        for _ in range(3):
            await asyncio.sleep(0.01)
            task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert "docker_rm_finished" in events
        assert "job_dir_cleaned" in events
        assert events.index("docker_rm_finished") < events.index("job_dir_cleaned")

    @pytest.mark.asyncio
    async def test_active_cleanup_tasks_retains_strong_reference(self, monkeypatch):
        worker = BrowserSandboxWorker()
        task_retained_during_cleanup = False

        class SlowRmProc:
            async def wait(self):
                nonlocal task_retained_during_cleanup
                task_retained_during_cleanup = (len(worker._active_cleanup_tasks) == 1)
                await asyncio.sleep(0.02)
                return 0

        async def fake_rm(*a, **kw):
            return SlowRmProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_rm)

        await worker._safe_cleanup_and_wait(None, "test-container-ref")
        assert task_retained_during_cleanup is True
        assert len(worker._active_cleanup_tasks) == 0

    @pytest.mark.asyncio
    async def test_hanging_docker_removal_reaped_on_timeout(self, monkeypatch):
        worker = BrowserSandboxWorker()
        kill_called = False
        reap_called = False

        class HangingRmProc:
            async def wait(self):
                if kill_called:
                    nonlocal reap_called
                    reap_called = True
                    return 0
                await asyncio.sleep(100.0)

            def kill(self):
                nonlocal kill_called
                kill_called = True

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            return HangingRmProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        # Run with short timeout
        await worker._cleanup_container_and_proc(None, "test-hang", cleanup_timeout_seconds=0.1)
        assert kill_called is True
        assert reap_called is True

    @pytest.mark.asyncio
    async def test_temporary_directory_cleanup_never_races_with_container_teardown(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        class TrackingRmProc:
            async def wait(self):
                order.append("container_rm_wait_start")
                await asyncio.sleep(0.02)
                order.append("container_rm_wait_end")
                return 0

        class TrackingProc:
            returncode = 1
            async def communicate(self):
                return b"", b"Error"

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                return TrackingRmProc()
            return TrackingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert "container_rm_wait_end" in order
        assert "job_dir_cleanup" in order
        assert order.index("container_rm_wait_end") < order.index("job_dir_cleanup")

    @pytest.mark.asyncio
    async def test_container_removal_failure_preserves_temporary_directory(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        class FailingRmProc:
            returncode = 1
            async def wait(self):
                order.append("container_rm_failed")
                return 1

        class FailingProc:
            returncode = 1
            async def communicate(self):
                return b"", b"Simulated container process error"

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                return FailingRmProc()
            return FailingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert "container_rm_failed" in order
        # Directory cleanup MUST NOT run when container teardown fails
        assert "job_dir_cleanup" not in order
        assert summary.teardown_confirmed is False
        assert "unconfirmed" in summary.status_message.lower()

    @pytest.mark.asyncio
    async def test_container_removal_timeout_preserves_temporary_directory(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        class HangingRmProc:
            def kill(self):
                order.append("rm_proc_killed")
            async def wait(self):
                order.append("rm_wait_hanging")
                await asyncio.sleep(100.0)
                return 0

        class HangingProc:
            async def communicate(self):
                await asyncio.sleep(100.0)
                return b"", b""

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                return HangingRmProc()
            return HangingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        # Fast monkeypatch of cleanup timeout inside worker
        orig_cleanup = worker._cleanup_container_and_proc
        async def fast_cleanup(proc, container_name, cleanup_timeout_seconds=0.05):
            return await orig_cleanup(proc, container_name, cleanup_timeout_seconds=0.05)
        monkeypatch.setattr(worker, "_cleanup_container_and_proc", fast_cleanup)

        orig_safe = worker._safe_cleanup_and_wait
        async def fast_safe(proc, container_name, timeout_seconds=0.1):
            return await orig_safe(proc, container_name, timeout_seconds=0.1)
        monkeypatch.setattr(worker, "_safe_cleanup_and_wait", fast_safe)

        # Force communicator timeout
        async def timeout_communicate():
            raise asyncio.TimeoutError()
        monkeypatch.setattr(HangingProc, "communicate", lambda s: timeout_communicate())

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert "job_dir_cleanup" not in order
        assert summary.status == BrowserWorkerStatus.TIMEOUT
        assert summary.teardown_confirmed is False
        assert "unconfirmed" in summary.status_message.lower()

    @pytest.mark.asyncio
    async def test_cleanup_task_exception_consumed_and_directory_preserved(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        class FailingProc:
            returncode = 1
            async def communicate(self):
                return b"", b"Error"

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                raise RuntimeError("Simulated Docker daemon failure during rm")
            return FailingProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        assert "job_dir_cleanup" not in order
        assert summary.teardown_confirmed is False

    @pytest.mark.asyncio
    async def test_cancellation_with_removal_failure_preserves_directory_and_raises(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        class FailingRmProc:
            returncode = 1
            async def wait(self):
                order.append("rm_failed")
                return 1

        class CancelProc:
            def kill(self):
                pass
            async def wait(self):
                return 0
            async def communicate(self):
                raise asyncio.CancelledError()

        async def fake_create_subprocess_exec(*cmd, **kwargs):
            if cmd[:3] == ("docker", "rm", "-f"):
                return FailingRmProc()
            return CancelProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

        task = asyncio.create_task(worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        ))

        with pytest.raises(asyncio.CancelledError):
            await task

        assert "rm_failed" in order
        assert "job_dir_cleanup" not in order

    def test_auto_mode_fails_closed_when_repo_digest_conflicts_with_image_id(self, monkeypatch):
        repo_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        config_id = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        # In auto mode, operator supplies config_id, but the repository has a published repo_digest
        worker = BrowserSandboxWorker(
            image_name="my-worker:latest",
            expected_digest=config_id,
            expected_digest_type="auto"
        )

        fake_stdout = json.dumps([{
            "Config": {"User": "1000:1000"},
            "RepoDigests": [f"my-worker@{repo_digest}"],
            "Id": config_id
        }])

        import subprocess
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("Res", (), {"returncode": 0, "stdout": fake_stdout, "stderr": ""})())

        audit = worker._perform_host_security_audit()
        assert audit.image_digest_verified is False
        assert audit.verified_image_ref is None
        assert any("Ambiguous identity in 'auto' mode" in r for r in audit.reasons)

    @pytest.mark.asyncio
    async def test_startup_failure_before_container_started_reports_none_teardown_and_cleans_dir(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker(expected_digest=VALID_TEST_DIGEST)
        monkeypatch.setattr(worker, "get_security_audit", lambda *args, **kwargs: _mock_safe_audit())

        order = []

        class TrackingJobDir:
            name = str(tmp_path)
            def cleanup(self):
                order.append("job_dir_cleanup")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", lambda prefix: TrackingJobDir())

        async def fake_create_subprocess_exec_fail(*cmd, **kwargs):
            raise FileNotFoundError("docker executable not found")

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec_fail)

        summary = await worker._execute_real_container_worker(
            sandbox_path=tmp_path,
            config=BrowserTestingConfig(),
            start_time=time.perf_counter()
        )

        # Container never started: job_dir cleans up, teardown_confirmed is None, no warning note
        assert "job_dir_cleanup" in order
        assert summary.teardown_confirmed is None
        assert "WARNING: container teardown unconfirmed" not in summary.status_message

    @pytest.mark.asyncio
    async def test_evaluate_and_run_forces_fresh_preflight_audit(self, tmp_path, monkeypatch):
        worker = BrowserSandboxWorker()
        refresh_calls = 0

        orig_get_security_audit = worker.get_security_audit
        def tracking_get_security_audit(force_refresh=False):
            nonlocal refresh_calls
            if force_refresh:
                refresh_calls += 1
            return orig_get_security_audit(force_refresh=force_refresh)

        monkeypatch.setattr(worker, "get_security_audit", tracking_get_security_audit)

        await worker.evaluate_and_run(
            sandbox_path=tmp_path,
            discovered_html_files=[],
            simulate_mock_for_test=False
        )

        assert refresh_calls >= 1


class TestFrontendBackendContractSerialization:
    """Tests serialization compatibility between backend models and frontend expectations."""

    def test_browser_testing_summary_serializes_all_ui_fields(self):
        summary = BrowserTestingSummary(
            status=BrowserWorkerStatus.BLOCKED,
            status_message="Blocked on host",
            status_statement="Blocked on host",
            is_sandboxed=False,
            is_simulated=False,
            worker_type="none",
            tested_pages_count=2,
            discovered_pages=["index.html", "about.html"],
            tested_pages=["index.html", "about.html"],
            skipped_pages=[],
            screenshots=[
                ScreenshotArtifact(
                    page_path="index.html",
                    viewport_name="desktop_standard",
                    width=1280,
                    height=800,
                    relative_image_path="screenshots/synthetic_index_desktop.png",
                    file_size_bytes=1024,
                    mime_type="image/png",
                    is_synthetic=True
                )
            ],
            checks=[
                BrowserCheckResult(
                    check_id="CHK-1",
                    check_name="DOM Load",
                    target="index.html",
                    viewport="desktop_standard",
                    status=CheckStatus.PASS,
                    title="DOM Checked",
                    message="All nodes valid",
                    evidence="ok"
                )
            ],
            passed_checks_count=1,
            failed_checks_count=0,
            skipped_checks_count=0,
            error_checks_count=0,
            execution_duration_ms=12.5,
            total_duration_ms=12.5
        )

        data = summary.model_dump()

        # Check frontend expected keys exist and are non-null
        assert data["status"] == "blocked"
        assert data["status_statement"] == "Blocked on host"
        assert data["is_simulated"] is False
        assert "tested_pages" in data and isinstance(data["tested_pages"], list)
        assert "discovered_pages" in data and isinstance(data["discovered_pages"], list)
        assert "screenshots" in data and len(data["screenshots"]) == 1
        assert "checks" in data and len(data["checks"]) == 1
        assert data["screenshots"][0]["is_synthetic"] is True
        assert data["security_audit"]["audit_verdict"] == "BLOCKED"
        assert isinstance(data["security_audit"]["reasons"], list)


class TestCoordinatorAndAPIIntegration:
    """Tests coordinator and API route integration for the browser worker."""

    @pytest.mark.asyncio
    async def test_coordinator_analyze_zip_default_blocked_browser_testing(self):
        coordinator = AnalysisCoordinator()
        zip_bytes = make_zip({
            "index.html": "<!DOCTYPE html><html><body><h1>Hello World</h1></body></html>",
            "app.py": "def main(): return 42\n",
        })

        report = await coordinator.analyze_zip(
            file_bytes=zip_bytes,
            archive_name="test_web.zip",
            simulate_browser_worker=False,
        )

        assert report.browser_testing_summary is not None
        assert report.browser_testing_summary.status == BrowserWorkerStatus.BLOCKED

    @pytest.mark.asyncio
    async def test_health_endpoint_exposes_browser_worker(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/api/health")
            assert res.status_code == 200
            data = res.json()
            assert "browser_worker" in data
            bw = data["browser_worker"]
            assert "status" in bw
            assert "available" in bw
            assert "security_status" in bw
            assert "audit" in bw

    @pytest.mark.asyncio
    async def test_config_endpoint_exposes_browser_worker_status(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/api/config")
            assert res.status_code == 200
            data = res.json()
            assert "browser_worker_status" in data
            assert "browser_worker_available" in data
            assert "browser_worker_simulation_allowed" in data

    @pytest.mark.asyncio
    async def test_analyze_endpoint_default_rejects_mock_simulation(self, monkeypatch):
        monkeypatch.setattr(settings, "ALLOW_BROWSER_WORKER_SIMULATION", False)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            zip_bytes = make_zip({
                "index.html": "<!DOCTYPE html><html><body><h1>API Test</h1></body></html>",
            })
            files = {"file": ("project.zip", zip_bytes, "application/zip")}
            data = {"simulate_browser_worker": "true"}

            res = await client.post("/api/analyze", files=files, data=data)
            assert res.status_code == 200
            body = res.json()
            assert "browser_testing_summary" in body
            # Must remain BLOCKED because server setting is disabled
            assert body["browser_testing_summary"]["status"] == "blocked"
            assert body["browser_testing_summary"]["is_simulated"] is False

    @pytest.mark.asyncio
    async def test_analyze_endpoint_allows_mock_simulation_when_configured(self, monkeypatch):
        monkeypatch.setattr(settings, "ALLOW_BROWSER_WORKER_SIMULATION", True)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            zip_bytes = make_zip({
                "index.html": "<!DOCTYPE html><html><body><h1>API Test</h1></body></html>",
            })
            files = {"file": ("project.zip", zip_bytes, "application/zip")}
            data = {"simulate_browser_worker": "true"}

            res = await client.post("/api/analyze", files=files, data=data)
            assert res.status_code == 200
            body = res.json()
            assert "browser_testing_summary" in body
            assert body["browser_testing_summary"]["status"] == "completed"
            assert body["browser_testing_summary"]["is_simulated"] is True
            assert body["browser_testing_summary"]["worker_type"] == "mock_sandbox_simulation"
