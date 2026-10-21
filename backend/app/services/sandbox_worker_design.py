"""Formal Architecture & Interface Design for Future Isolated Browser-Testing Worker.

This module defines the architectural specifications, security boundary requirements,
and interfaces for the future isolated browser & visual testing worker.

NON-NEGOTIABLE SECURITY PRINCIPLES:
1. HOST IMMUNITY: Never execute, import, evaluate, build, install, launch, or test
   uploaded project code on the Windows host.
2. SANDBOX ISOLATION: An uploaded application may ONLY run inside a disposable, ephemeral
   container with:
   - Non-root UID execution (UID 1000:1000)
   - Read-only root filesystem (`--read-only`) with tmpfs for ephemeral scratch (`--tmpfs /tmp:rw,noexec,nosuid,size=64m`)
   - Dropped Linux capabilities (`--cap-drop=ALL`)
   - Disabled privilege escalation (`--security-opt=no-new-privileges`)
   - Strict resource ceilings: 512MB RAM (`--memory=512m`), 1 CPU core (`--cpus=1.0`), 60s execution timeout
   - Network isolation: `--network=none` or strictly isolated internal virtual bridge without external gateway
   - Zero host credential mount: No host SSH keys, AWS credentials, env files, or host docker.sock.
   - Immediate disposal: Container destroyed (`--rm`) immediately upon run completion.
3. REAL PLAYWRIGHT AUTOMATION: Once safe isolation is verified:
   - Headless Chromium inside container captures screenshots at explicit viewports:
     * Mobile: 375x667
     * Tablet: 768x1024
     * Desktop: 1280x800 and 1920x1080
   - Page console errors, network 4xx/5xx failures, and unhandled JS exceptions recorded.
4. LOCAL VISION MODEL INTEGRATION:
   - Explicitly note: 'qwen2.5-coder:1.5b' is a text/code model and CANNOT perform image inspection.
   - Image visual analysis requires a verified local multimodal vision model (e.g. 'llava:7b', 'qwen2-vl', or 'bakllava')
     running locally via Ollama with verified image input support.
   - When no vision model is available, mark image interpretation as UNAVAILABLE.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class IsolationStatus(str, Enum):
    UNAVAILABLE = "unavailable"
    BLOCKED = "blocked"
    NOT_CONFIGURED = "not_configured"
    READY = "ready"


@dataclass
class ViewportConfig:
    name: str
    width: int
    height: int
    device_scale_factor: float = 1.0
    is_mobile: bool = False
    has_touch: bool = False


STANDARD_VIEWPORTS: List[ViewportConfig] = [
    ViewportConfig(name="mobile_portrait", width=375, height=667, device_scale_factor=2.0, is_mobile=True, has_touch=True),
    ViewportConfig(name="tablet_portrait", width=768, height=1024, device_scale_factor=2.0, is_mobile=True, has_touch=True),
    ViewportConfig(name="desktop_standard", width=1280, height=800, device_scale_factor=1.0, is_mobile=False, has_touch=False),
    ViewportConfig(name="desktop_wide", width=1920, height=1080, device_scale_factor=1.0, is_mobile=False, has_touch=False),
]


@dataclass
class BrowserTestingArtifacts:
    """Artifacts collected by genuine Playwright execution in a verified sandbox."""
    route: str
    viewport: str
    screenshot_png_path: str
    console_errors: List[str] = field(default_factory=list)
    failed_network_requests: List[str] = field(default_factory=list)
    page_dom_snapshot_path: Optional[str] = None
    execution_duration_ms: float = 0.0


@dataclass
class SandboxSecurityAudit:
    """Verification checklist for isolated container execution."""
    docker_daemon_running: bool = False
    hardened_profile_present: bool = False
    non_root_user_verified: bool = False
    read_only_rootfs_verified: bool = False
    dropped_caps_verified: bool = False
    isolated_network_verified: bool = False
    resource_limits_enforced: bool = False
    local_vision_model_present: bool = False
    vision_model_name: Optional[str] = None

    def is_safe_to_execute(self) -> bool:
        """Returns True ONLY if all required container isolation boundaries are verified."""
        return (
            self.docker_daemon_running
            and self.hardened_profile_present
            and self.non_root_user_verified
            and self.read_only_rootfs_verified
            and self.dropped_caps_verified
            and self.isolated_network_verified
            and self.resource_limits_enforced
        )


def check_host_isolation_status() -> SandboxSecurityAudit:
    """
    Evaluates host system for verified safe isolation boundaries.
    Currently returns strictly False because host execution is prohibited
    and Docker daemon is not active.
    """
    return SandboxSecurityAudit(
        docker_daemon_running=False,
        hardened_profile_present=False,
        non_root_user_verified=False,
        read_only_rootfs_verified=False,
        dropped_caps_verified=False,
        isolated_network_verified=False,
        resource_limits_enforced=False,
        local_vision_model_present=False,
        vision_model_name=None
    )
