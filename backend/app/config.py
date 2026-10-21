"""Configuration settings for AI Testing Agent."""
import ipaddress
import urllib.parse
from typing import List, Optional
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def is_loopback_address(url_or_host: str) -> bool:
    """
    Validates that a URL or hostname strictly points to a local loopback address.
    Accepts:
      - 'localhost' and subdomains like '*.localhost' (RFC 6761)
      - IPv4 loopback: 127.0.0.0/8 (127.0.0.1, 127.0.1.1, etc.)
      - IPv6 loopback: ::1 or [::1]
    Rejects:
      - Public IP addresses, LAN/private IP addresses (192.168.*, 10.*, 172.16-31.*)
      - Any non-localhost domain name (evil.com, etc.)
      - Any invalid scheme or malformed URI
      - Ambiguous userinfo (@), backslashes, or protocol-relative patterns
    """
    clean = (url_or_host or "").strip()
    if not clean or "@" in clean or "\\" in clean or clean.startswith("//") or clean.startswith("/\\"):
        return False
    try:
        parsed = urllib.parse.urlsplit(clean if "://" in clean else f"http://{clean}")
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username or parsed.password:
            return False
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname or hostname.endswith("."):
            return False
        if hostname == "localhost" or hostname.endswith(".localhost"):
            return True
        clean_ip = hostname.strip("[]")
        try:
            ip = ipaddress.ip_address(clean_ip)
            return ip.is_loopback
        except ValueError:
            return False
    except Exception:
        return False


class Settings(BaseSettings):
    """Application configuration with environment variable override support."""
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    APP_NAME: str = "Local AI Testing Agent (Local Ollama)"
    APP_VERSION: str = "0.2.0"
    DEBUG: bool = False

    # Upload & Extraction Security Limits
    MAX_UPLOAD_SIZE_BYTES: int = 25 * 1024 * 1024  # 25 MB
    MAX_EXTRACTED_SIZE_BYTES: int = 60 * 1024 * 1024  # 60 MB
    MAX_FILE_COUNT: int = 500
    MAX_SINGLE_FILE_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB
    MAX_COMPRESSION_RATIO: float = 100.0  # Archive bomb defense

    # Tooling
    RUFF_EXECUTABLE: Optional[str] = None  # None for auto-detect

    # Ollama Local Diagnosis Configuration (Zero Cloud Cost)
    LLM_PROVIDER: str = "ollama"  # "ollama" (default local), "mock", "none"
    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "qwen2.5-coder:1.5b"
    OLLAMA_TIMEOUT_SECONDS: float = 30.0
    OLLAMA_MAX_OUTPUT_TOKENS: int = 1024

    # Optional legacy fallback compatibility (not used in zero-cost local mode)
    LLM_API_KEY: Optional[str] = None
    LLM_MODEL: Optional[str] = None

    # Browser Sandbox Worker Configuration (Proof-of-Concept Boundaries)
    ALLOW_BROWSER_WORKER_SIMULATION: bool = False
    BROWSER_WORKER_IMAGE_NAME: str = "ai-testing-agent-browser-worker:local"
    BROWSER_WORKER_IMAGE_DIGEST: Optional[str] = None
    # Explicit configuration contract for container image digest verification:
    # "auto"        -> Match OCI RepoDigests first; fall back to local Image Config ID ONLY IF no conflicting
    #                  RepoDigests exist for target repository (local unpushed build). Fails closed if ambiguous.
    # "repo_digest" -> Strictly require OCI repository manifest digest in RepoDigests (e.g. repo@sha256:...).
    # "image_id"    -> Strictly require local Docker Image Config ID in Id (sha256:...).
    BROWSER_WORKER_DIGEST_TYPE: str = "auto"
    MAX_BROWSER_RESULTS_JSON_BYTES: int = 2 * 1024 * 1024  # 2 MiB
    MAX_BROWSER_SCREENSHOT_BYTES: int = 5 * 1024 * 1024  # 5 MiB

    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ]

    @field_validator("OLLAMA_BASE_URL")
    @classmethod
    def validate_loopback_endpoint(cls, v: str) -> str:
        if not is_loopback_address(v):
            raise ValueError(
                f"Security violation: OLLAMA_BASE_URL must strictly be a local loopback address "
                f"(127.0.0.1, localhost, ::1). Received non-loopback endpoint: '{v}'"
            )
        return v.rstrip("/")

    @field_validator("BROWSER_WORKER_DIGEST_TYPE")
    @classmethod
    def validate_browser_worker_digest_type(cls, v: str) -> str:
        clean = (v or "").strip().lower()
        if clean not in ("auto", "repo_digest", "image_id"):
            raise ValueError(
                f"Security violation: BROWSER_WORKER_DIGEST_TYPE must be 'auto', 'repo_digest', or 'image_id'. "
                f"Received: '{v}'"
            )
        return clean


settings = Settings()
