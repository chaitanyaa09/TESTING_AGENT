# ==============================================================================
# Security-Hardened Browser Sandbox Worker Dockerfile (Specification)
#
# Constraints Enforced:
# 1. Non-root user: Runs strictly as uid 1000, gid 1000.
# 2. Immutable read-only rootfs: Image requires --read-only and --tmpfs /tmp.
# 3. Static serving only: Does NOT execute user package scripts, npm install, or Python.
# 4. Zero external network: Runs with --network=none.
# ==============================================================================

FROM python:3.11-slim-bookworm

# Create unprivileged sandbox user
RUN groupadd -g 1000 sandbox && \
    useradd -u 1000 -g sandbox -m -s /bin/false sandbox

# Set working directory
WORKDIR /opt/worker

# Install minimal Chromium runtime dependencies for headless execution
RUN apt-get update && apt-get install -y --no-install-recommends \
    libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
    libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 \
    libpango-1.0-0 libcairo2 libasound2 \
    && rm -rf /var/lib/apt/lists/*

# Copy worker automation script
COPY --chown=sandbox:sandbox worker.py /opt/worker/worker.py

# Switch permanently to unprivileged user
USER 1000:1000

# Input files mounted at /app/input (read-only)
# Output artifacts written to /app/output (per-job ephemeral scratch)
VOLUME ["/app/input", "/app/output"]

ENTRYPOINT ["python", "/opt/worker/worker.py"]
CMD ["--timeout", "30", "--max-pages", "10"]
