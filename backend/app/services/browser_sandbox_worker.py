"""Security-first isolated browser-testing worker proof of concept.

Enforces strict host immunity and container sandboxing:
- Prohibits executing, importing, compiling, or launching uploaded code on the host.
- Verifies container runtime boundaries (non-root UID, read-only rootfs, dropped caps,
  --network=none, memory/cpu ceilings, and ephemeral workspace cleanup).
- Restricts navigation strictly to local project files; rejects private IPs, cloud metadata,
  and external networks at both network and application layers.
- Safely reports worker status as BLOCKED when Docker daemon is not active.

Worker-Side In-Browser Navigation & Route Interception Policy Specification:
When a live worker image is executed, headless Chromium must enforce an internal
request route interceptor (e.g. Playwright `page.route('**/*', handler)`):
1. Scheme policy: Only 'http:' loopback requests to the local server (127.0.0.1:8080)
   are permitted. All 'data:', 'file:', 'javascript:', 'chrome:', 'blob:', 'ws:', 'wss:'
   requests initiated by user scripts are immediately aborted ('blockedbyclient').
2. SSRF / Cloud Metadata: Requests to 169.254.169.254, RFC 1918 subnets, or external
   domains are aborted before DNS resolution.
3. Subresources & Iframes: Any subresource (img, script, link, iframe) attempting
   cross-origin or non-loopback egress is aborted.
4. Popups & Downloads: 'page.on("dialog")' auto-dismisses alerts; 'acceptDownloads'
   is set to False; popups ('context.on("page")') are prevented.
"""
import asyncio
import ipaddress
import json
import logging
import os
import posixpath
import re
import stat
import subprocess
import tempfile
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.app.config import settings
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
    ViewportConfig,
)

logger = logging.getLogger(__name__)

# Cloud metadata IP (AWS, GCP, Azure, OpenStack)
CLOUD_METADATA_IP = "169.254.169.254"

# Dangerous, privileged, or internal daemon ports strictly blocked on loopback
# to prevent port scanning, inter-protocol SSRF, or host service abuse
DANGEROUS_PORTS = {
    21, 22, 23, 25, 53, 110, 111, 135, 137, 138, 139, 143, 445,
    1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379,
    11211, 11434, 27017, 28017
}

# Cryptographic SHA256 image digest validation pattern (e.g. sha256:<64 hex>)
SHA256_DIGEST_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$", re.IGNORECASE)

# Bounded 1x1 mock PNG bytes for simulated test artifacts
MOCK_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4"
    b"\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfe\r\xefs\x8b\x00\x00\x00\x00IEND\xaeB`\x82"
)


def is_url_permitted(url: str, allowed_host: str = "127.0.0.1") -> Tuple[bool, str]:
    """
    Validates whether a navigation URL or asset path is strictly permitted inside the sandbox.
    Rejects protocol-relative URLs, URL-encoded evasions, ambiguous backslashes, userinfo,
    cloud metadata endpoints, RFC 1918 private IPs, external hosts, dangerous service ports,
    and arbitrary schemes.
    """
    clean_url = (url or "").strip()
    if not clean_url:
        return False, "Empty URL"

    # Reject embedded nul bytes or control characters in raw input
    if "\x00" in clean_url or "%00" in clean_url.lower():
        return False, "Security violation: nul byte in URL is prohibited"

    if any(ord(c) < 32 for c in clean_url if c not in "\t\n\r"):
        return False, "Security violation: control characters in URL are prohibited"

    if "%%" in clean_url:
        return False, "Security violation: consecutive percent characters in URL"

    # Robust, bounded iterative unquoting (up to 5 passes to reach fixpoint).
    # Fails closed if encoding continues changing after 5 passes or reveals prohibited bytes.
    MAX_UNQUOTE_PASSES = 5
    unquoted = clean_url
    for _ in range(MAX_UNQUOTE_PASSES):
        next_unquoted = urllib.parse.unquote(unquoted)
        if next_unquoted == unquoted:
            break
        # Inspect intermediate forms for prohibited NUL, control bytes, or consecutive percents
        if "\x00" in next_unquoted or "%00" in next_unquoted.lower():
            return False, "Security violation: nul byte in URL is prohibited"
        if any(ord(c) < 32 for c in next_unquoted if c not in "\t\n\r"):
            return False, "Security violation: control characters in URL are prohibited"
        if "%%" in next_unquoted:
            return False, "Security violation: consecutive percent characters in URL"
        unquoted = next_unquoted
    else:
        # Loop finished without breaking: input exceeds bounded normalization limit
        return False, "Security violation: excessive or nested percent-encoding detected in URL"

    # Inspect for sensitive encoded sequences that remain ambiguous in unquoted string
    if "%" in unquoted:
        upper_unquoted = unquoted.upper()
        for dangerous_hex in ("%2F", "%5C", "%2E", "%00", "%3A", "%40"):
            if dangerous_hex in upper_unquoted:
                return False, f"Security violation: ambiguous encoded sequence '{dangerous_hex}' in URL"

    # 1. Structural check for protocol-relative or ambiguous network paths (both raw and unquoted)
    for check_str in (clean_url, unquoted):
        if (
            check_str.startswith("//")
            or check_str.startswith("\\\\")
            or check_str.startswith("/\\")
            or check_str.startswith("\\/")
        ):
            return False, f"Security violation: protocol-relative or network-share URL '{clean_url}' is forbidden"

        if "\\" in check_str:
            return False, "Security violation: backslashes in URLs are forbidden"

    # 2. Dangerous pseudourl schemes
    for check_str in (clean_url.lower(), unquoted.lower()):
        for dangerous in (
            "javascript:", "data:", "vbscript:", "file:", "about:",
            "blob:", "chrome:", "view-source:", "ws:", "wss:"
        ):
            if check_str.startswith(dangerous):
                return False, f"Forbidden URL scheme '{dangerous[:-1]}'; only relative paths or loopback HTTP allowed"

    # 3. Structural URL split
    try:
        parsed = urllib.parse.urlsplit(clean_url)
    except Exception as e:
        return False, f"Malformed URL syntax: {type(e).__name__}"

    # If netloc exists without scheme (e.g. host:port without scheme), reject as ambiguous network destination
    if parsed.netloc and not parsed.scheme:
        return False, f"Security violation: ambiguous network destination in '{clean_url}'"

    # Also check unquoted split for hidden scheme/netloc
    try:
        unquoted_parsed = urllib.parse.urlsplit(unquoted)
        if unquoted_parsed.netloc and not unquoted_parsed.scheme:
            return False, f"Security violation: ambiguous network destination in '{clean_url}'"
    except Exception:
        pass

    # 4. Handle scheme presence
    if parsed.scheme:
        if parsed.scheme.lower() not in ("http", "https"):
            return False, f"Forbidden URL scheme '{parsed.scheme}'; only HTTP/HTTPS or relative local paths allowed"

        netloc = parsed.netloc
        if not netloc:
            return False, "Missing authority/host in URL"

        # Check for userinfo (e.g. user:pass@host) in raw, parsed, and unquoted
        if "@" in netloc or "@" in unquoted or parsed.username or parsed.password:
            return False, "Security violation: userinfo (@) in navigation URL is prohibited"

        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            return False, "Missing hostname in URL"

        # Trailing dots in hosts are prohibited to prevent DNS ambiguity
        if hostname.endswith("."):
            return False, f"Security violation: trailing dot in host '{hostname}' is prohibited"

        canonical_host = hostname

        # Handle IPv6 zone identifiers if present (e.g. fe80::1%eth0)
        if "%" in canonical_host:
            canonical_host = canonical_host.split("%", 1)[0]

        # Strictly block cloud metadata IP
        if canonical_host == CLOUD_METADATA_IP:
            return False, f"Security violation: access to cloud metadata endpoint ({CLOUD_METADATA_IP}) is strictly forbidden"

        # Validate target port: prevent port scanning and dangerous daemon targeting
        if parsed.port is not None:
            if parsed.port in DANGEROUS_PORTS:
                return False, f"Security violation: access to dangerous service port {parsed.port} on loopback is prohibited"

        # Verify path has no directory traversal
        raw_path = parsed.path or ""
        unquoted_path = urllib.parse.unquote(raw_path)
        if ".." in raw_path.split("/") or ".." in unquoted_path.split("/"):
            return False, "Directory traversal ('..') sequence detected in URL path"

        # Check IP address representation (standard, integer, or hex)
        clean_ip_str = canonical_host.strip("[]")
        ip = None
        try:
            ip = ipaddress.ip_address(clean_ip_str)
        except ValueError:
            try:
                if clean_ip_str.isdigit():
                    ip = ipaddress.ip_address(int(clean_ip_str))
                elif clean_ip_str.lower().startswith("0x"):
                    ip = ipaddress.ip_address(int(clean_ip_str, 16))
            except Exception:
                ip = None

        if ip is not None:
            # Check IPv4-mapped IPv6
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped

            if str(ip) == CLOUD_METADATA_IP or ip.is_link_local:
                return False, f"Security violation: link-local or metadata IP '{canonical_host}' is forbidden"

            if ip.is_private and not ip.is_loopback:
                return False, f"Security violation: private intranet IP '{canonical_host}' is forbidden"

            if ip.is_loopback:
                return True, "Permitted loopback target"

            return False, f"Security violation: non-loopback IP '{canonical_host}' is forbidden under network isolation"

        # Domain names: must strictly match localhost or allowed_host
        if canonical_host in ("localhost", "127.0.0.1", allowed_host) or canonical_host.endswith(".localhost"):
            return True, "Permitted local host"

        return False, f"Security violation: outbound connection to external host '{hostname}' is prohibited"

    # 5. No scheme present: must be a legitimate relative asset path
    if ":" in clean_url or ":" in unquoted:
        return False, "Ambiguous URL scheme or port in relative path"

    if ".." in clean_url.split("/") or ".." in unquoted.split("/"):
        return False, "Directory traversal ('..') sequence detected in URL"

    return True, "Permitted relative local path"


def validate_artifact_path(relative_path: str, output_dir: Path) -> Tuple[bool, Optional[Path], str]:
    """
    Validates that a worker-returned artifact path resides strictly inside output_dir
    and has no directory traversal, drive letters, UNC paths, symlinks, Windows junctions,
    nul bytes, or absolute paths.
    """
    raw = relative_path or ""
    if not raw:
        return False, None, "Empty artifact path"

    # Reject embedded nul bytes or control characters
    if "\x00" in raw or any(ord(c) < 32 for c in raw if c not in "\t\n\r"):
        return False, None, "Illegal control or nul character in artifact path"

    clean = raw.replace("\\", "/").strip()
    if not clean:
        return False, None, "Empty artifact path"

    # Unquote and verify no encoded nul or traversal
    unquoted = urllib.parse.unquote(clean)
    if "\x00" in unquoted or any(ord(c) < 32 for c in unquoted if c not in "\t\n\r"):
        return False, None, "Illegal control or nul character in artifact path"

    if clean.startswith("/") or unquoted.startswith("/") or ":" in clean or ":" in unquoted:
        return False, None, f"Illegal artifact path (traversal or absolute): '{relative_path}'"

    if ".." in clean.split("/") or ".." in unquoted.split("/"):
        return False, None, f"Illegal artifact path (traversal): '{relative_path}'"

    resolved_output = output_dir.resolve()
    try:
        candidate = (resolved_output / clean).resolve()
        candidate.relative_to(resolved_output)
    except Exception:
        return False, None, f"Artifact path escapes designated output directory: '{relative_path}'"

    # Defend against symlink or Windows junction escapes on the candidate itself
    try:
        if candidate.is_symlink():
            return False, None, f"Artifact path cannot be a symbolic link: '{relative_path}'"
        if hasattr(os.path, "isjunction") and os.path.isjunction(candidate):
            return False, None, f"Artifact path cannot be a junction point: '{relative_path}'"
    except Exception:
        pass

    # Verify no ancestor directory between candidate and resolved_output is a symlink or junction
    try:
        current = candidate.parent
        while current != resolved_output and current != current.parent:
            if current.is_symlink():
                return False, None, f"Artifact ancestor directory cannot be a symbolic link: '{current.name}'"
            if hasattr(os.path, "isjunction") and os.path.isjunction(current):
                return False, None, f"Artifact ancestor directory cannot be a junction point: '{current.name}'"
            current = current.parent
    except Exception:
        pass

    return True, candidate, "Valid artifact path"


def parse_docker_image_ref(image_ref: str) -> Tuple[str, Optional[str], Optional[str]]:
    """
    Parses a Docker / OCI image reference into (repository, tag, digest).
    Correctly distinguishes registry hostnames with port numbers (e.g., localhost:5000/worker:v1)
    from image tags by only considering tags on the final path component.
    Examples:
      - 'ai-testing-worker' -> ('ai-testing-worker', None, None)
      - 'ai-testing-worker:latest' -> ('ai-testing-worker', 'latest', None)
      - 'localhost:5000/org/worker:v1' -> ('localhost:5000/org/worker', 'v1', None)
      - 'localhost:5000/org/worker@sha256:...' -> ('localhost:5000/org/worker', None, 'sha256:...')
      - 'localhost:5000/org/worker:v1@sha256:...' -> ('localhost:5000/org/worker', 'v1', 'sha256:...')
      - 'sha256:<64hex>' -> ('', None, 'sha256:<64hex>')
    """
    raw = (image_ref or "").strip()
    if not raw:
        return "", None, None

    if raw.startswith("sha256:") and "/" not in raw and "@" not in raw:
        return "", None, raw.lower()

    ref_part, at_char, digest_part = raw.partition("@")
    digest = digest_part.strip().lower() if at_char else None

    if "/" in ref_part:
        prefix, _, last_component = ref_part.rpartition("/")
        if ":" in last_component:
            repo_base, _, tag = last_component.partition(":")
            repo = f"{prefix}/{repo_base}"
        else:
            repo = ref_part
            tag = None
    else:
        if ":" in ref_part:
            repo, _, tag = ref_part.partition(":")
        else:
            repo = ref_part
            tag = None

    return repo, tag if tag else None, digest


class BrowserSandboxWorker:
    """
    Orchestrates the containerized browser worker with strict preflight verification.
    """

    def __init__(
        self,
        image_name: Optional[str] = None,
        expected_digest: Optional[str] = None,
        expected_digest_type: Optional[str] = None
    ):
        self.image_name = (image_name or settings.BROWSER_WORKER_IMAGE_NAME).strip()
        self.expected_digest = (
            expected_digest if expected_digest is not None else settings.BROWSER_WORKER_IMAGE_DIGEST
        )
        if self.expected_digest:
            self.expected_digest = self.expected_digest.strip()
        self.expected_digest_type = (
            expected_digest_type or getattr(settings, "BROWSER_WORKER_DIGEST_TYPE", "auto")
        ).strip().lower()
        self._cached_audit: Optional[SandboxSecurityAudit] = None
        self._audit_timestamp: float = 0.0
        self.cache_ttl_seconds: float = 15.0
        self._active_cleanup_tasks: set = set()
        self._verified_identity_type: Optional[str] = None  # "repo_digest" or "image_id"
        self._verified_image_ref: Optional[str] = None

    def get_security_audit(self, force_refresh: bool = False) -> SandboxSecurityAudit:
        """Returns the current security audit, refreshing from host state if cache expired."""
        now = time.time()
        if not force_refresh and self._cached_audit is not None:
            age = now - self._audit_timestamp
            if age < self.cache_ttl_seconds:
                audit_copy = self._cached_audit.model_copy()
                audit_copy.cache_age_seconds = round(age, 2)
                return audit_copy

        audit = self._perform_host_security_audit()
        self._cached_audit = audit
        self._audit_timestamp = now
        return audit

    def _perform_host_security_audit(self) -> SandboxSecurityAudit:
        """
        Inspects local Docker availability, daemon status, and image trust safely via short-lived subprocess.
        Does not install packages, pull images, or contact the network.
        """
        audit = SandboxSecurityAudit(
            audit_timestamp_iso=datetime.now(timezone.utc).isoformat(),
            cache_age_seconds=0.0
        )

        # 1. Check Docker CLI
        try:
            res = subprocess.run(
                ["docker", "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=3
            )
            audit.docker_installed = (res.returncode == 0)
        except Exception:
            audit.docker_installed = False

        if not audit.docker_installed:
            audit.audit_verdict = "BLOCKED"
            audit.reasons.append("Docker CLI is not installed on host. Live browser testing is gated.")
            return audit

        # 2. Check Docker Daemon reachability
        try:
            res_info = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=3
            )
            audit.docker_daemon_running = (res_info.returncode == 0 and bool(res_info.stdout.strip()))
        except Exception:
            audit.docker_daemon_running = False

        if not audit.docker_daemon_running:
            audit.audit_verdict = "BLOCKED"
            audit.reasons.append("Docker daemon is not running on host. Live browser testing is gated.")
            return audit

        # 3. Check if local image is present without network pull
        try:
            res_img = subprocess.run(
                ["docker", "image", "inspect", self.image_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=3
            )
            audit.hardened_image_present = (res_img.returncode == 0)
            if audit.hardened_image_present:
                img_data = json.loads(res_img.stdout)[0]
                config = img_data.get("Config", {})
                user_val = config.get("User", "")
                audit.non_root_user_enforced = (user_val == "1000:1000" or user_val == "1000")

                # Check digest pinning
                repo_digests = img_data.get("RepoDigests", [])
                image_id = img_data.get("Id", "")
                if self.expected_digest:
                    if not SHA256_DIGEST_PATTERN.match(self.expected_digest):
                        audit.image_digest_verified = False
                        audit.digest_type = None
                        audit.verified_image_ref = None
                        self._verified_identity_type = None
                        self._verified_image_ref = None
                        audit.reasons.append(
                            f"Invalid expected image digest format '{self.expected_digest}'; "
                            f"must be 'sha256:<64 hex characters>'."
                        )
                    elif self.expected_digest_type not in ("auto", "repo_digest", "image_id"):
                        audit.image_digest_verified = False
                        audit.digest_type = None
                        audit.verified_image_ref = None
                        self._verified_identity_type = None
                        self._verified_image_ref = None
                        audit.reasons.append(
                            f"Invalid expected_digest_type '{self.expected_digest_type}'; "
                            f"must be 'auto', 'repo_digest', or 'image_id'."
                        )
                    else:
                        exp_lower = self.expected_digest.lower()
                        target_repo, target_tag, _ = parse_docker_image_ref(self.image_name)
                        if not target_repo:
                            audit.image_digest_verified = False
                            audit.digest_type = None
                            audit.verified_image_ref = None
                            self._verified_identity_type = None
                            self._verified_image_ref = None
                            audit.reasons.append(
                                f"Invalid image_name '{self.image_name}'; unable to parse repository name."
                            )
                        else:
                            # Match against RepoDigests (OCI repository manifest digests)
                            matching_repo_digest = None
                            for entry in repo_digests:
                                if not entry or not isinstance(entry, str):
                                    continue
                                rd_repo, rd_tag, rd_digest = parse_docker_image_ref(entry)
                                if not rd_digest or not SHA256_DIGEST_PATTERN.match(rd_digest):
                                    continue
                                if rd_digest != exp_lower:
                                    continue
                                # Strict repository check: must match target repository
                                if rd_repo.lower() != target_repo.lower():
                                    audit.reasons.append(
                                        f"Security violation: inspected RepoDigest '{entry}' matches digest '{exp_lower}' "
                                        f"but belongs to repository '{rd_repo}', which does not match target repository '{target_repo}'."
                                    )
                                    continue
                                matching_repo_digest = f"{target_repo}@{exp_lower}"
                                break

                            # Match against Image Config ID (local Docker image ID)
                            matching_image_id = None
                            if image_id and isinstance(image_id, str):
                                id_clean = image_id.strip().lower()
                                if not id_clean.startswith("sha256:"):
                                    id_clean = f"sha256:{id_clean}"
                                if id_clean == exp_lower and SHA256_DIGEST_PATTERN.match(id_clean):
                                    matching_image_id = id_clean

                            # Enforce explicit configuration contract
                            verified_type = None
                            verified_ref = None

                            if self.expected_digest_type == "repo_digest":
                                if matching_repo_digest:
                                    verified_type = "repo_digest"
                                    verified_ref = matching_repo_digest
                                elif matching_image_id:
                                    audit.reasons.append(
                                        f"Security contract violation: configured digest_type is 'repo_digest', "
                                        f"but expected digest '{self.expected_digest}' only matches local Image Config ID '{matching_image_id}'."
                                    )
                                else:
                                    audit.reasons.append(
                                        f"Image digest mismatch: expected repo_digest '{self.expected_digest}' "
                                        f"not found in RepoDigests for repository '{target_repo}'."
                                    )
                            elif self.expected_digest_type == "image_id":
                                if matching_image_id:
                                    verified_type = "image_id"
                                    verified_ref = matching_image_id
                                elif matching_repo_digest:
                                    audit.reasons.append(
                                        f"Security contract violation: configured digest_type is 'image_id', "
                                        f"but expected digest '{self.expected_digest}' matches repository manifest digest '{matching_repo_digest}'."
                                    )
                                else:
                                    audit.reasons.append(
                                        f"Image digest mismatch: expected image_id '{self.expected_digest}' "
                                        f"does not match inspected Image Config ID '{image_id}'."
                                    )
                            else:  # "auto"
                                if matching_repo_digest:
                                    verified_type = "repo_digest"
                                    verified_ref = matching_repo_digest
                                elif matching_image_id:
                                    # Deterministic rule: Fall back to local Image Config ID ONLY IF no conflicting
                                    # RepoDigests exist for target_repo. If target_repo has a published repo digest
                                    # that differed from expected_digest, fail closed to prevent ambiguous identity.
                                    target_has_conflicting_repo_digest = False
                                    for entry in repo_digests:
                                        if not entry or not isinstance(entry, str):
                                            continue
                                        rd_repo, _, rd_dig = parse_docker_image_ref(entry)
                                        if rd_repo.lower() == target_repo.lower() and rd_dig != exp_lower:
                                            target_has_conflicting_repo_digest = True
                                            break

                                    if target_has_conflicting_repo_digest:
                                        audit.reasons.append(
                                            f"Ambiguous identity in 'auto' mode: repository '{target_repo}' has a conflicting "
                                            f"manifest digest in RepoDigests, but expected digest matched local Image Config ID. "
                                            f"Configure BROWSER_WORKER_DIGEST_TYPE='image_id' to explicitly bind local Image Config ID."
                                        )
                                    else:
                                        verified_type = "image_id"
                                        verified_ref = matching_image_id
                                else:
                                    audit.reasons.append(
                                        f"Image digest mismatch; expected '{self.expected_digest}' did not match "
                                        f"any repository manifest digest in RepoDigests for '{target_repo}' or Image Config ID."
                                    )

                        if verified_ref:
                            audit.image_digest_verified = True
                            audit.digest_type = verified_type
                            audit.verified_image_ref = verified_ref
                            self._verified_identity_type = verified_type
                            self._verified_image_ref = verified_ref
                        else:
                            audit.image_digest_verified = False
                            audit.digest_type = None
                            audit.verified_image_ref = None
                            self._verified_identity_type = None
                            self._verified_image_ref = None
                else:
                    audit.image_digest_verified = False
                    audit.digest_type = None
                    audit.verified_image_ref = None
                    self._verified_identity_type = None
                    self._verified_image_ref = None
                    audit.reasons.append("Image digest pinning is not configured; cryptographic provenance is unverified.")
            else:
                audit.reasons.append(f"Hardened worker container image '{self.image_name}' is not present locally.")
        except Exception as e:
            audit.hardened_image_present = False
            audit.reasons.append(f"Failed to inspect container image: {type(e).__name__}")

        # Verification of command-level boundaries
        audit.read_only_rootfs_enforced = audit.hardened_image_present
        audit.dropped_caps_enforced = audit.hardened_image_present
        audit.no_new_privileges_enforced = audit.hardened_image_present
        audit.network_disabled_enforced = audit.hardened_image_present
        audit.resource_limits_enforced = audit.hardened_image_present
        audit.host_filesystem_isolated = audit.hardened_image_present

        if not audit.hardened_image_present:
            audit.audit_verdict = "UNAVAILABLE"
        elif not audit.image_digest_verified:
            audit.audit_verdict = "UNVERIFIED"
        elif audit.is_safe_to_execute():
            audit.audit_verdict = "READY"
        else:
            audit.audit_verdict = "BLOCKED"

        return audit

    def is_available(self) -> bool:
        """
        Returns True if and only if safe container execution is verified.
        In Phase 2M-B, live execution remains strictly disabled.
        """
        # Safety gate: Live execution remains disabled by policy
        return False

    def get_status_info(self) -> Dict[str, Any]:
        """Provides a structured dictionary of worker readiness and security audit."""
        audit = self.get_security_audit()
        status, reason = self.get_status_description()
        return {
            "status": status.value,
            "available": self.is_available(),
            "reason": reason,
            "security_status": audit.audit_verdict,
            "audit": audit.model_dump(),
        }

    def get_status_description(self) -> Tuple[BrowserWorkerStatus, str]:
        """Provides an honest status and human-readable explanation of worker readiness."""
        audit = self.get_security_audit()
        if not audit.docker_installed:
            return (
                BrowserWorkerStatus.BLOCKED,
                "Docker is not installed on the host. Live browser testing is blocked to maintain host immunity."
            )
        if not audit.docker_daemon_running:
            return (
                BrowserWorkerStatus.BLOCKED,
                "Docker daemon is not running on the host. Live browser testing is blocked to prevent host execution."
            )
        if not audit.hardened_image_present:
            return (
                BrowserWorkerStatus.UNAVAILABLE,
                f"Required hardened container image '{self.image_name}' is not present locally. Network image pulls are prohibited."
            )
        if not audit.image_digest_verified:
            return (
                BrowserWorkerStatus.UNAVAILABLE,
                "Container image cryptographic digest is unverified. Live execution is disabled to maintain host immunity."
            )
        return (
            BrowserWorkerStatus.READY,
            "Isolated container sandbox worker is configured and ready for live execution."
        )

    async def evaluate_and_run(
        self,
        sandbox_path: Path,
        discovered_html_files: List[Path],
        config: Optional[BrowserTestingConfig] = None,
        simulate_mock_for_test: bool = False
    ) -> BrowserTestingSummary:
        """
        Coordinates worker execution asynchronously. If container runtime is blocked/unavailable,
        returns an honest BLOCKED/UNAVAILABLE summary without executing code on the host.
        If simulate_mock_for_test is enabled AND server configuration permits simulation, runs the safe mock seam.
        """
        cfg = config or BrowserTestingConfig()
        start_time = time.perf_counter()

        # Always force refresh preflight security audit before starting an evaluation/run
        audit = self.get_security_audit(force_refresh=True)
        status, message = self.get_status_description()

        discovered_rel_pages = []
        for p in discovered_html_files:
            try:
                discovered_rel_pages.append(p.relative_to(sandbox_path).as_posix())
            except Exception:
                discovered_rel_pages.append(p.name)

        # Check simulation seam authorization
        if simulate_mock_for_test:
            if not settings.ALLOW_BROWSER_WORKER_SIMULATION:
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.BLOCKED,
                    status_message="Browser worker simulation is disabled on this server (ALLOW_BROWSER_WORKER_SIMULATION=False).",
                    status_statement="Simulation requested by client but prohibited by server configuration.",
                    is_sandboxed=False,
                    is_simulated=False,
                    worker_type="none",
                    security_audit=audit,
                    tested_pages_count=0,
                    discovered_pages=discovered_rel_pages[:cfg.max_pages],
                    tested_pages=[],
                    skipped_pages=discovered_rel_pages[:cfg.max_pages],
                    screenshots=[],
                    console_errors=[],
                    failed_requests=[],
                    checks=[
                        BrowserCheckResult(
                            check_id="SIM-GATE-001",
                            check_name="Simulation Authorization Gate",
                            target="server_config",
                            status=CheckStatus.SKIPPED,
                            title="Simulation Prohibited",
                            message="Client requested simulate_browser_worker=True, but server configuration rejects mock simulation.",
                            evidence="ALLOW_BROWSER_WORKER_SIMULATION=False",
                            duration_ms=1.0
                        )
                    ],
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )
            return self.execute_mock_simulation(sandbox_path, discovered_html_files, cfg, start_time)

        # If live execution cannot be verified, return blocked state
        if not self.is_available():
            return BrowserTestingSummary(
                status=status,
                status_message=message,
                status_statement=message,
                is_sandboxed=False,
                is_simulated=False,
                worker_type="none",
                security_audit=audit,
                tested_pages_count=0,
                discovered_pages=discovered_rel_pages[:cfg.max_pages],
                tested_pages=[],
                skipped_pages=discovered_rel_pages[:cfg.max_pages],
                screenshots=[],
                console_errors=[],
                failed_requests=[],
                checks=[
                    BrowserCheckResult(
                        check_id="AUDIT-GATE-001",
                        check_name="Container Sandbox Boundary Audit",
                        target="docker_daemon",
                        status=CheckStatus.SKIPPED,
                        title="Sandbox Boundary Check",
                        message=message,
                        evidence=f"Audit verdict: {audit.audit_verdict}",
                        reason="; ".join(audit.reasons) if audit.reasons else message,
                        duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                    )
                ],
                execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
            )

        # Real container launch would occur here if is_available() == True
        return await self._execute_real_container_worker(sandbox_path, cfg, start_time)

    def execute_mock_simulation(
        self,
        sandbox_path: Path,
        discovered_html_files: List[Path],
        config: BrowserTestingConfig,
        start_time: float
    ) -> BrowserTestingSummary:
        """
        Deterministic, safe in-process mock simulator for testing frontend/backend contract,
        artifact path validation, and reporting without code execution.
        Explicitly marked with is_simulated=True and worker_type='mock_sandbox_simulation'.
        """
        discovered_pages: List[str] = []
        for p in discovered_html_files:
            try:
                discovered_pages.append(p.relative_to(sandbox_path).as_posix())
            except Exception:
                discovered_pages.append(p.name)

        pages_to_test = discovered_pages[:config.max_pages]
        checks: List[BrowserCheckResult] = []
        screenshots: List[ScreenshotArtifact] = []
        console_errors: List[ConsoleErrorItem] = []
        failed_requests: List[FailedRequestItem] = []

        # Validate entry point
        entry = config.entry_point
        has_entry = entry in discovered_pages or any(p.endswith(entry) for p in discovered_pages)
        if has_entry:
            checks.append(BrowserCheckResult(
                check_id="MOCK-ENTRY-001",
                check_name="Entry Point Reachability",
                target=entry,
                status=CheckStatus.PASS,
                title="Entry Point Found",
                message=f"Configured entry point '{entry}' discovered in project repository.",
                evidence=f"Configured entry point '{entry}' discovered in project repository.",
                duration_ms=5.0
            ))
        else:
            checks.append(BrowserCheckResult(
                check_id="MOCK-ENTRY-001",
                check_name="Entry Point Reachability",
                target=entry,
                status=CheckStatus.FAIL,
                title="Entry Point Missing",
                message=f"Configured entry point '{entry}' was not found in discovered pages.",
                evidence=f"Configured entry point '{entry}' was not found in discovered pages.",
                reason="Missing primary HTML entry file in repository root.",
                suggested_fix="Ensure project includes an index.html file in repository root.",
                duration_ms=5.0
            ))

        for page in pages_to_test:
            # Check URL safety policy
            permitted, reason = is_url_permitted(page)
            if not permitted:
                checks.append(BrowserCheckResult(
                    check_id="MOCK-POLICY-001",
                    check_name="Destination URL Policy",
                    target=page,
                    status=CheckStatus.FAIL,
                    title="URL Policy Rejection",
                    message=reason,
                    evidence=page,
                    reason=reason,
                    duration_ms=2.0
                ))
                continue

            # Simulate viewport screenshot artifact
            for vp in config.allowed_viewports:
                clean_name = posixpath.splitext(posixpath.basename(page))[0]
                img_rel = f"screenshots/synthetic_{clean_name}_{vp.name}.png"
                valid, dest_path, path_msg = validate_artifact_path(img_rel, sandbox_path)
                if valid and dest_path:
                    try:
                        dest_path.parent.mkdir(parents=True, exist_ok=True)
                        dest_path.write_bytes(MOCK_PNG_BYTES)
                        actual_size = len(MOCK_PNG_BYTES)
                    except Exception:
                        actual_size = len(MOCK_PNG_BYTES)

                    screenshots.append(ScreenshotArtifact(
                        page_path=page,
                        viewport_name=vp.name,
                        width=vp.width,
                        height=vp.height,
                        relative_image_path=img_rel,
                        file_size_bytes=actual_size,
                        mime_type="image/png",
                        is_synthetic=True
                    ))
                else:
                    checks.append(BrowserCheckResult(
                        check_id="MOCK-PATH-001",
                        check_name="Screenshot Artifact Path Validation",
                        target=img_rel,
                        status=CheckStatus.ERROR,
                        title="Invalid Artifact Path",
                        message=path_msg,
                        evidence=img_rel,
                        reason=path_msg,
                        duration_ms=1.0
                    ))

            checks.append(BrowserCheckResult(
                check_id="MOCK-DOM-001",
                check_name="Page DOM Load",
                target=page,
                status=CheckStatus.PASS,
                title="DOM Verification (Simulated)",
                message=f"Static DOM structure of '{page}' verified in mock simulation.",
                evidence=f"Static DOM of '{page}' verified.",
                duration_ms=10.0
            ))

        duration_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        passed = sum(1 for c in checks if c.status == CheckStatus.PASS)
        failed = sum(1 for c in checks if c.status == CheckStatus.FAIL)
        skipped = sum(1 for c in checks if c.status == CheckStatus.SKIPPED)
        errors = sum(1 for c in checks if c.status == CheckStatus.ERROR)

        return BrowserTestingSummary(
            status=BrowserWorkerStatus.COMPLETED,
            status_message="MOCK SIMULATION: Simulated browser testing completed with synthetic artifacts.",
            status_statement="MOCK SIMULATION: Synthetic test run. No container or browser was executed.",
            is_sandboxed=False,
            is_simulated=True,
            worker_type="mock_sandbox_simulation",
            security_audit=self.get_security_audit(),
            tested_pages_count=len(pages_to_test),
            discovered_pages=discovered_pages,
            tested_pages=pages_to_test,
            skipped_pages=[p for p in discovered_pages if p not in pages_to_test],
            screenshots=screenshots,
            console_errors=console_errors,
            failed_requests=failed_requests,
            checks=checks,
            passed_checks_count=passed,
            failed_checks_count=failed,
            skipped_checks_count=skipped,
            error_checks_count=errors,
            execution_duration_ms=duration_ms,
            total_duration_ms=duration_ms
        )

    def _build_container_run_command(
        self,
        sandbox_path: Path,
        output_dir: Path,
        container_name: str,
        config: Optional[BrowserTestingConfig] = None,
        verified_image_ref: Optional[str] = None
    ) -> List[str]:
        """
        Constructs the hardened docker run command enforcing all isolation boundaries and digest pinning.
        Guarantees that preflight identity and invocation identity match, rejects mutable tags,
        and distinguishes between Image Config IDs and OCI repository manifest digests.
        """
        cfg = config or BrowserTestingConfig()
        if not self.expected_digest or not SHA256_DIGEST_PATTERN.match(self.expected_digest):
            raise ValueError(
                "Security violation: Docker container invocation requires an approved, immutable "
                "SHA-256 image digest. Execution of unpinned or mutable tags is prohibited."
            )

        exp_lower = self.expected_digest.lower()
        target_repo, target_tag, _ = parse_docker_image_ref(self.image_name)

        # Determine target image reference:
        # 1. Passed explicitly from preflight verification
        # 2. Or cached on worker instance from prior preflight verification
        # 3. Or derived safely from expected_digest if called standalone
        if verified_image_ref:
            pinned_image = verified_image_ref
        elif self._verified_image_ref:
            pinned_image = self._verified_image_ref
        elif self._verified_identity_type == "image_id":
            pinned_image = exp_lower
        elif self._verified_identity_type == "repo_digest":
            pinned_image = f"{target_repo}@{exp_lower}"
        else:
            # Standalone call fallback (e.g. direct test helper call)
            if self.image_name.startswith("sha256:") and "/" not in self.image_name and "@" not in self.image_name:
                pinned_image = exp_lower
            else:
                pinned_image = f"{target_repo}@{exp_lower}"

        # 1. Enforce that pinned_image is not a mutable tag fallback
        if pinned_image == self.image_name and not ("@" in self.image_name or (self.image_name.startswith("sha256:") and "/" not in self.image_name)):
            raise ValueError(
                f"Security violation: mutable tag fallback detected for '{self.image_name}'. "
                "Execution must bind an immutable SHA-256 reference."
            )

        # 2. Enforce that the expected digest is present in the pinned reference
        if exp_lower not in pinned_image.lower():
            raise ValueError(
                f"Security violation: invocation image reference '{pinned_image}' does not bind "
                f"expected digest '{self.expected_digest}'."
            )

        # 3. Prevent preflight identity from silently diverging if preflight ran
        if self._verified_image_ref and pinned_image != self._verified_image_ref:
            raise ValueError(
                f"Security violation: invocation identity '{pinned_image}' diverged from "
                f"preflight-verified identity '{self._verified_image_ref}'."
            )

        # 4. If pinned_image is an Image Config ID (starts with sha256:), it must NOT have '@' or repo prefix
        if pinned_image.startswith("sha256:") and "@" in pinned_image:
            raise ValueError(
                f"Security violation: Image Config ID '{pinned_image}' must not be formatted with '@' repository prefix."
            )

        # 5. If pinned_image is a repo digest (contains '@'), ensure repository matches target_repo exactly
        if "@" in pinned_image:
            p_repo, _, p_dig = parse_docker_image_ref(pinned_image)
            if p_repo.lower() != target_repo.lower():
                raise ValueError(
                    f"Security violation: invocation image repository '{p_repo}' does not match "
                    f"target repository '{target_repo}'."
                )
            if not p_dig or p_dig.lower() != exp_lower:
                raise ValueError(
                    f"Security violation: invocation image digest '{p_dig}' does not match "
                    f"expected digest '{exp_lower}'."
                )

        return [
            "docker", "run",
            "--name", container_name,
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "--memory=512m",
            "--cpus=1.0",
            "--pids-limit=64",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{sandbox_path.resolve()}:/app/input:ro",
            "-v", f"{output_dir.resolve()}:/app/output:rw",
            pinned_image,
            "--timeout", str(int(cfg.timeout_seconds)),
            "--max-pages", str(cfg.max_pages),
        ]

    @staticmethod
    async def _cleanup_container_and_proc(
        proc: Optional[asyncio.subprocess.Process],
        container_name: str,
        cleanup_timeout_seconds: float = 5.0
    ) -> bool:
        """
        Safely and deterministically reaps the host runner subprocess and destroys the container.
        Enforces bounded timeouts and shields execution to avoid orphan subprocesses or containers.
        Returns True ONLY if container removal was confirmed with exit code 0; False on timeout or error.
        """
        if proc is not None:
            try:
                proc.kill()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=cleanup_timeout_seconds)
                except (asyncio.TimeoutError, TimeoutError):
                    logger.warning("Host subprocess wait timed out during cleanup for %s", container_name)
                except ProcessLookupError:
                    pass
            except ProcessLookupError:
                pass
            except Exception as e:
                logger.warning("Host subprocess kill error during cleanup: %s", type(e).__name__)

        try:
            kill_proc = await asyncio.create_subprocess_exec(
                "docker", "rm", "-f", container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL
            )
            try:
                rc = await asyncio.wait_for(kill_proc.wait(), timeout=cleanup_timeout_seconds)
                proc_rc = getattr(kill_proc, "returncode", rc)
                if rc == 0 or proc_rc == 0:
                    return True
                logger.warning("Container removal command exited with non-zero code %s for %s", rc, container_name)
                return False
            except (asyncio.TimeoutError, TimeoutError):
                logger.warning("Container removal timed out after %ss for %s", cleanup_timeout_seconds, container_name)
                try:
                    kill_proc.kill()
                    try:
                        await asyncio.wait_for(kill_proc.wait(), timeout=2.0)
                    except Exception:
                        pass
                except Exception:
                    pass
                return False
        except Exception as e:
            logger.warning("Failed to invoke container removal for %s: %s", container_name, type(e).__name__)
            return False

    async def _safe_cleanup_and_wait(
        self,
        proc: Optional[asyncio.subprocess.Process],
        container_name: str,
        timeout_seconds: float = 12.0
    ) -> bool:
        """
        Invokes container/process cleanup in a shielded background task, retains a strong task
        reference, and awaits its completion even if the calling task receives CancelledError
        (repeatedly or during cleanup). Enforces a bounded timeout to prevent hanging.
        Returns True if teardown was confirmed; False on timeout, failure, or cancellation before completion.
        """
        cleanup_task = asyncio.create_task(
            self._cleanup_container_and_proc(proc, container_name)
        )
        self._active_cleanup_tasks.add(cleanup_task)
        cleanup_task.add_done_callback(self._active_cleanup_tasks.discard)

        teardown_confirmed = False
        deadline = time.perf_counter() + timeout_seconds
        while not cleanup_task.done():
            remaining = max(0.1, deadline - time.perf_counter())
            if remaining <= 0.1:
                logger.warning(
                    "Cleanup wait exceeded bounded limit of %ss for container %s; teardown unconfirmed.",
                    timeout_seconds, container_name
                )
                break
            try:
                await asyncio.wait_for(asyncio.shield(cleanup_task), timeout=remaining)
            except asyncio.CancelledError:
                # Outer task received CancelledError while awaiting cleanup.
                # Continue waiting so cleanup finishes before caller handles directory preservation/cleanup
                pass
            except (asyncio.TimeoutError, TimeoutError):
                logger.warning(
                    "Cleanup wait timed out after %ss for container %s.",
                    timeout_seconds, container_name
                )
                break
            except Exception as e:
                logger.warning("Unexpected error during cleanup wait for %s: %s", container_name, type(e).__name__)
                break

        # Consume any exception from cleanup_task to prevent Unhandled Task Exception warnings
        if cleanup_task.done() and not cleanup_task.cancelled():
            exc = cleanup_task.exception()
            if exc:
                logger.warning("Container cleanup task completed with exception: %s", type(exc).__name__)
                teardown_confirmed = False
            else:
                teardown_confirmed = bool(cleanup_task.result())

        return teardown_confirmed

    async def _execute_real_container_worker(
        self,
        sandbox_path: Path,
        config: BrowserTestingConfig,
        start_time: float
    ) -> BrowserTestingSummary:
        """
        Executes real container worker asynchronously with bounded descriptor-based output ingestion,
        size guards, artifact path validation, and shielded cancellation/timeout cleanup.
        """
        # Always force refresh preflight security audit before starting an evaluation/run
        audit = self.get_security_audit(force_refresh=True)
        if (
            not self.expected_digest
            or not audit.is_safe_to_execute()
            or not audit.image_digest_verified
            or not audit.verified_image_ref
        ):
            return BrowserTestingSummary(
                status=BrowserWorkerStatus.BLOCKED,
                status_message="Container execution blocked: Image cryptographic digest or container isolation boundaries unverified.",
                status_statement="Security preflight check failed; execution aborted to protect host.",
                is_sandboxed=False,
                is_simulated=False,
                worker_type="container_sandbox",
                security_audit=audit,
                execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
            )

        job_dir = tempfile.TemporaryDirectory(prefix="ai_test_browser_job_")
        job_path = Path(job_dir.name).resolve()
        output_dir = job_path / "output"
        output_dir.mkdir(parents=True, exist_ok=True)

        container_name = f"ai-test-worker-{uuid.uuid4().hex[:12]}"
        container_started = False
        cleanup_confirmed = False
        try:
            cmd = self._build_container_run_command(
                sandbox_path,
                output_dir,
                container_name,
                config,
                verified_image_ref=audit.verified_image_ref
            )
        except ValueError as e:
            return BrowserTestingSummary(
                status=BrowserWorkerStatus.BLOCKED,
                status_message=str(e),
                status_statement="Invalid container configuration; execution aborted.",
                is_sandboxed=False,
                is_simulated=False,
                worker_type="container_sandbox",
                security_audit=audit,
                execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
            )

        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            container_started = True

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=config.timeout_seconds + 5.0
            )

            if proc.returncode != 0:
                cleanup_confirmed = await self._safe_cleanup_and_wait(proc, container_name)
                err_text = stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else ""
                sanitized_err = err_text.replace(str(sandbox_path), "[input_dir]").replace(str(job_path), "[job_dir]")
                teardown_note = "" if cleanup_confirmed else " [WARNING: container teardown unconfirmed; directory preserved]"
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message=f"Browser container worker exited with code {proc.returncode}: {sanitized_err[:180]}{teardown_note}",
                    status_statement=f"Container process error: {sanitized_err[:180]}{teardown_note}",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=cleanup_confirmed,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            # Container exited cleanly with return code 0 (--rm removes container on exit)
            cleanup_confirmed = True

            # Ingest and validate results.json with bounded file size limit and descriptor-based no-follow opening
            results_file = output_dir / "results.json"
            if not results_file.exists():
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message="Worker failed to produce results.json artifact.",
                    status_statement="Worker completed without results.json output.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            # Pre-open checks on candidate
            if results_file.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(results_file)):
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message="Worker results.json is a symbolic link or junction; rejected for security.",
                    status_statement="Symlink or junction results artifact rejected.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            try:
                results_file.resolve().relative_to(output_dir.resolve())
            except Exception:
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message="Worker results.json escapes designated output directory.",
                    status_statement="Artifact escaping output directory rejected.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            max_json_bytes = settings.MAX_BROWSER_RESULTS_JSON_BYTES

            # Safe descriptor-based open with O_NOFOLLOW where supported
            open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            if hasattr(os, "O_BINARY"):
                open_flags |= os.O_BINARY

            try:
                fd = os.open(str(results_file), open_flags)
            except OSError as e:
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message=f"Failed to open results.json safely (possible symlink/junction): {type(e).__name__}",
                    status_statement="Results file open rejected by security flags.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return BrowserTestingSummary(
                        status=BrowserWorkerStatus.FAILED,
                        status_message="Worker results.json is not a regular file.",
                        status_statement="Non-regular results artifact rejected.",
                        is_sandboxed=True,
                        is_simulated=False,
                        worker_type="container_sandbox",
                        security_audit=audit,
                        teardown_confirmed=True,
                        execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                        total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                    )

                # Post-open lstat verification for platforms lacking O_NOFOLLOW (e.g. Windows)
                try:
                    lst = os.lstat(str(results_file))
                    if stat.S_ISLNK(lst.st_mode) or (hasattr(os.path, "isjunction") and os.path.isjunction(str(results_file))):
                        return BrowserTestingSummary(
                            status=BrowserWorkerStatus.FAILED,
                            status_message="Worker results.json detected as symbolic link or junction on descriptor audit.",
                            status_statement="Symlink or junction results artifact rejected.",
                            is_sandboxed=True,
                            is_simulated=False,
                            worker_type="container_sandbox",
                            security_audit=audit,
                            teardown_confirmed=True,
                            execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                            total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                        )
                except Exception:
                    pass

                if st.st_size > max_json_bytes or st.st_size == 0:
                    return BrowserTestingSummary(
                        status=BrowserWorkerStatus.FAILED,
                        status_message=f"Worker results.json size ({st.st_size} bytes) invalid or exceeds limit of {max_json_bytes} bytes.",
                        status_statement="Oversized or empty worker results artifact rejected.",
                        is_sandboxed=True,
                        is_simulated=False,
                        worker_type="container_sandbox",
                        security_audit=audit,
                        teardown_confirmed=True,
                        execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                        total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                    )

                raw_bytes = os.read(fd, max_json_bytes + 1)
                if len(raw_bytes) > max_json_bytes:
                    return BrowserTestingSummary(
                        status=BrowserWorkerStatus.FAILED,
                        status_message=f"Worker results.json read exceeds limit of {max_json_bytes} bytes.",
                        status_statement="Oversized worker results artifact rejected.",
                        is_sandboxed=True,
                        is_simulated=False,
                        worker_type="container_sandbox",
                        security_audit=audit,
                        teardown_confirmed=True,
                        execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                        total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                    )
            finally:
                os.close(fd)

            # Safe JSON parse
            try:
                data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            except Exception as e:
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message=f"Malformed worker output JSON: {type(e).__name__}",
                    status_statement="Worker produced non-JSON or corrupted results file.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            if not isinstance(data, dict):
                return BrowserTestingSummary(
                    status=BrowserWorkerStatus.FAILED,
                    status_message="Worker output JSON root must be an object.",
                    status_statement="Worker produced non-object JSON structure.",
                    is_sandboxed=True,
                    is_simulated=False,
                    worker_type="container_sandbox",
                    security_audit=audit,
                    teardown_confirmed=True,
                    execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                    total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
                )

            # Validate each screenshot artifact against directory traversal, symlinks, and disk limits
            validated_screenshots: List[ScreenshotArtifact] = []
            max_shot_bytes = settings.MAX_BROWSER_SCREENSHOT_BYTES
            raw_screenshots = data.get("screenshots", [])
            if isinstance(raw_screenshots, list):
                for shot_item in raw_screenshots:
                    if not isinstance(shot_item, dict):
                        continue
                    img_rel = shot_item.get("relative_image_path", "")
                    valid, disk_path, msg = validate_artifact_path(img_rel, output_dir)
                    if not valid or disk_path is None or not disk_path.is_file():
                        continue

                    # Check symlink or junction escape via lstat to avoid following links
                    try:
                        lst = disk_path.lstat()
                        if stat.S_ISLNK(lst.st_mode) or (hasattr(os.path, "isjunction") and os.path.isjunction(disk_path)):
                            continue
                        actual_shot_size = lst.st_size
                    except Exception:
                        continue

                    if actual_shot_size > max_shot_bytes or actual_shot_size == 0:
                        continue

                    validated_screenshots.append(ScreenshotArtifact(
                        page_path=str(shot_item.get("page_path", "")),
                        viewport_name=str(shot_item.get("viewport_name", "")),
                        width=int(shot_item.get("width", 1280)),
                        height=int(shot_item.get("height", 800)),
                        relative_image_path=img_rel,
                        file_size_bytes=actual_shot_size,
                        mime_type="image/png",
                        is_synthetic=False
                    ))

            data["screenshots"] = [s.model_dump() for s in validated_screenshots]
            data["is_sandboxed"] = True
            data["is_simulated"] = False
            data["worker_type"] = "container_sandbox"
            data["security_audit"] = audit.model_dump()
            data["teardown_confirmed"] = True

            summary = BrowserTestingSummary.model_validate(data)
            return summary

        except (asyncio.TimeoutError, TimeoutError):
            cleanup_confirmed = await self._safe_cleanup_and_wait(proc, container_name)
            teardown_note = " (container terminated)" if cleanup_confirmed else " (container teardown unconfirmed; directory preserved)"
            return BrowserTestingSummary(
                status=BrowserWorkerStatus.TIMEOUT,
                status_message=f"Container execution exceeded time limit of {config.timeout_seconds}s{teardown_note}.",
                status_statement=f"Browser testing timed out{teardown_note}.",
                is_sandboxed=True,
                is_simulated=False,
                worker_type="container_sandbox",
                security_audit=audit,
                teardown_confirmed=cleanup_confirmed,
                execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
            )
        except asyncio.CancelledError:
            if container_started:
                try:
                    cleanup_confirmed = await self._safe_cleanup_and_wait(proc, container_name)
                except Exception:
                    cleanup_confirmed = False
            raise
        except Exception as e:
            if container_started:
                cleanup_confirmed = await self._safe_cleanup_and_wait(proc, container_name)
                teardown_note = "" if cleanup_confirmed else " [WARNING: container teardown unconfirmed; directory preserved]"
                summary_teardown = cleanup_confirmed
            else:
                teardown_note = ""
                summary_teardown = None

            return BrowserTestingSummary(
                status=BrowserWorkerStatus.FAILED,
                status_message=f"Container execution failure: {type(e).__name__}{teardown_note}",
                status_statement=f"Container execution failed: {type(e).__name__}{teardown_note}",
                is_sandboxed=True,
                is_simulated=False,
                worker_type="container_sandbox",
                security_audit=audit,
                teardown_confirmed=summary_teardown,
                execution_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                total_duration_ms=round((time.perf_counter() - start_time) * 1000.0, 2)
            )
        finally:
            if container_started and not cleanup_confirmed:
                logger.error(
                    "Preserving temporary directory %s because container %s teardown was not confirmed.",
                    job_path, container_name
                )
            else:
                try:
                    job_dir.cleanup()
                except Exception as e:
                    logger.warning("Job directory cleanup error: %s", type(e).__name__)
