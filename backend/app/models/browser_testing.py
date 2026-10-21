"""Pydantic data models for isolated browser testing worker and visual inspection."""
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class BrowserWorkerStatus(str, Enum):
    BLOCKED = "blocked"
    UNAVAILABLE = "unavailable"
    DISABLED = "disabled"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class CheckStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIPPED = "skipped"
    ERROR = "error"


class ViewportConfig(BaseModel):
    name: str
    width: int = Field(..., ge=320, le=3840)
    height: int = Field(..., ge=240, le=2160)
    device_scale_factor: float = Field(1.0, ge=1.0, le=3.0)
    is_mobile: bool = False
    has_touch: bool = False


STANDARD_VIEWPORTS: List[ViewportConfig] = [
    ViewportConfig(name="mobile_portrait", width=375, height=667, device_scale_factor=2.0, is_mobile=True, has_touch=True),
    ViewportConfig(name="tablet_portrait", width=768, height=1024, device_scale_factor=2.0, is_mobile=True, has_touch=True),
    ViewportConfig(name="desktop_standard", width=1280, height=800, device_scale_factor=1.0, is_mobile=False, has_touch=False),
]


class ConsoleErrorItem(BaseModel):
    level: str = "error"
    message: str = Field(..., max_length=1000)
    source: Optional[str] = None
    line_number: Optional[int] = None
    column_number: Optional[int] = None


class FailedRequestItem(BaseModel):
    url: str = Field(..., max_length=500)
    method: str = "GET"
    status_code: Optional[int] = None
    failure_reason: str = Field(..., max_length=500)


class ScreenshotArtifact(BaseModel):
    page_path: str = Field(..., max_length=200)
    viewport_name: str
    width: int
    height: int
    relative_image_path: str
    file_size_bytes: int = Field(..., ge=0, le=5 * 1024 * 1024)  # Max 5 MB
    mime_type: str = "image/png"
    is_synthetic: bool = False


class BrowserCheckResult(BaseModel):
    check_id: str = ""
    check_name: str
    target: str
    viewport: str = "all"
    status: CheckStatus
    title: str = ""
    message: str = ""
    evidence: str = Field("", max_length=500)
    reason: Optional[str] = Field(None, max_length=500)
    suggested_fix: Optional[str] = None
    duration_ms: float = 0.0


class SandboxSecurityAudit(BaseModel):
    """Explicit verification checklist for isolated container execution."""
    docker_installed: bool = False
    docker_daemon_running: bool = False
    hardened_image_present: bool = False
    image_digest_verified: bool = False
    digest_type: Optional[str] = None  # "repo_digest" or "image_id"
    verified_image_ref: Optional[str] = None  # Exact immutable reference (e.g. repo@sha256:... or sha256:...)
    non_root_user_enforced: bool = False
    read_only_rootfs_enforced: bool = False
    dropped_caps_enforced: bool = False
    no_new_privileges_enforced: bool = False
    network_disabled_enforced: bool = False
    resource_limits_enforced: bool = False
    host_filesystem_isolated: bool = False
    audit_verdict: str = "BLOCKED"
    audit_timestamp_iso: str = ""
    cache_age_seconds: float = 0.0
    reasons: List[str] = Field(default_factory=list)

    def is_safe_to_execute(self) -> bool:
        """Returns True ONLY if all required container isolation boundaries and immutable identity are verified."""
        return (
            self.docker_installed
            and self.docker_daemon_running
            and self.hardened_image_present
            and self.image_digest_verified
            and bool(self.verified_image_ref)
            and self.non_root_user_enforced
            and self.read_only_rootfs_enforced
            and self.dropped_caps_enforced
            and self.no_new_privileges_enforced
            and self.network_disabled_enforced
            and self.resource_limits_enforced
            and self.host_filesystem_isolated
        )


class BrowserTestingConfig(BaseModel):
    """Strict configuration boundaries for browser automation."""
    entry_point: str = "index.html"
    max_pages: int = Field(10, ge=1, le=25)
    max_depth: int = Field(2, ge=1, le=5)
    timeout_seconds: float = Field(30.0, ge=5.0, le=60.0)
    allowed_viewports: List[ViewportConfig] = Field(default_factory=lambda: list(STANDARD_VIEWPORTS))
    network_policy: str = "none"  # "none" is mandatory for untrusted code
    max_screenshot_bytes: int = 5 * 1024 * 1024  # 5 MB per screenshot


class BrowserTestingSummary(BaseModel):
    """Honest reporting of browser testing results and container sandboxing state."""
    status: BrowserWorkerStatus = BrowserWorkerStatus.BLOCKED
    status_message: str = "Browser worker execution is blocked: Docker daemon is offline."
    status_statement: str = "Browser worker execution is blocked: Docker daemon is offline."
    is_sandboxed: bool = False
    is_simulated: bool = False
    worker_type: str = "none"
    security_audit: SandboxSecurityAudit = Field(default_factory=SandboxSecurityAudit)
    tested_pages_count: int = 0
    discovered_pages: List[str] = Field(default_factory=list)
    tested_pages: List[str] = Field(default_factory=list)
    skipped_pages: List[str] = Field(default_factory=list)
    screenshots: List[ScreenshotArtifact] = Field(default_factory=list)
    console_errors: List[ConsoleErrorItem] = Field(default_factory=list)
    failed_requests: List[FailedRequestItem] = Field(default_factory=list)
    checks: List[BrowserCheckResult] = Field(default_factory=list)
    passed_checks_count: int = 0
    failed_checks_count: int = 0
    skipped_checks_count: int = 0
    error_checks_count: int = 0
    execution_duration_ms: float = 0.0
    total_duration_ms: float = 0.0
    teardown_confirmed: Optional[bool] = None
    limitations: List[str] = Field(default_factory=lambda: [
        "Headless Chromium container execution requires an active local Docker daemon and verified image.",
        "Network access is disabled (--network=none); external resources (CDNs, Google Fonts) will not load.",
        "Browser testing network isolation relies on container-level network disabling; application-layer URL filters do not guarantee complete protection against in-browser JavaScript redirects, popups, WebSockets, or service workers.",
        "Dynamic form submissions, user logins, and payment flows are excluded for safety.",
        "Visual screenshot inspection requires separate multimodal AI vision model integration.",
        "Container teardown must be deterministically confirmed before temporary directories are unlinked; unconfirmed removals preserve directories for host safety."
    ])
