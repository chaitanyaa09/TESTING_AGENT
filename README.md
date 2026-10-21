# Local AI Testing Agent (Phase 2)

A local-first, read-only static analysis and syntax error diagnostic system for Python projects. Built with **FastAPI (Python 3.14)** and **React + Vite (TypeScript)**.

---

## Architecture Overview

```
c:\VU\AI_TESTING_AGENT\
├── backend/
│   ├── app/
│   │   ├── main.py                     # FastAPI application, CORS & root routes
│   │   ├── config.py                   # App configuration & security limits
│   │   ├── models/
│   │   │   ├── findings.py             # Factual findings schema (rule, severity, line/col, etc.)
│   │   │   ├── summary.py              # Project summary, file tree, report schema
│   │   │   └── diagnosis.py            # Diagnosis request & response models
│   │   ├── services/
│   │   │   ├── archive_validator.py    # Safe ZIP extraction, path traversal & bomb checks
│   │   │   ├── project_scanner.py      # Binary detection & folder filtering
│   │   │   ├── project_inventory.py    # Frameworks, entry points, manifests & bounded context builder
│   │   │   ├── ast_analyzer.py         # Read-only AST syntax parser & structural checks
│   │   │   ├── ruff_analyzer.py        # Ruff CLI integration & severity normalization
│   │   │   ├── analyzer_coordinator.py # Pipeline coordinator, sandboxing & consent gating
│   │   │   └── diagnosis/
│   │   │       ├── base.py             # Provider-independent DiagnosisProvider ABC
│   │   │       ├── rule_based.py       # Deterministic stack trace & traceback correlator
│   │   │       ├── mock.py             # Simulated provider for testing
│   │   │       ├── ollama_provider.py  # Local Ollama LLM provider (qwen2.5-coder:1.5b, loopback security)
│   │   │       ├── openai_provider.py  # Optional legacy provider
│   │   │       └── factory.py          # Provider factory (prioritizes local Ollama)
│   │   └── api/
│   │       └── routes.py               # /api/health, /api/config, /api/analyze
│   ├── tests/                          # 129 unit & integration tests
│   │   ├── fixtures/                   # Known syntax errors & valid projects
│   │   ├── test_archive_validator.py   # Security & limit tests
│   │   ├── test_ast_analyzer.py        # AST syntax error precision tests
│   │   ├── test_ruff_analyzer.py       # Ruff integration tests
│   │   ├── test_diagnosis.py           # Diagnosis & stack frame correlation tests
│   │   ├── test_ollama_provider.py     # Local Ollama loopback security & fallback tests
│   │   ├── test_phase2_llm_and_safety.py # LLM schema validation, fallback & consent tests
│   │   ├── test_multi_language_and_coverage.py # Multi-language, coordinator & coverage tests
│   │   └── test_api.py                 # End-to-end API tests
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   └── verify_sample_project.py        # Standalone verification script
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── Header.tsx              # Connectivity, Ruff & provider status badges
│   │   │   ├── UploadForm.tsx          # Accessible dropzone, client validation, cancel & consent toggle
│   │   │   ├── ProjectUnderstandingView.tsx # Architectural inventory (frameworks, entry points, internal graph)
│   │   │   ├── ProjectSummaryView.tsx  # File stats & honest partial analysis warnings
│   │   │   ├── FileTree.tsx            # Interactive project directory explorer
│   │   │   ├── FindingsList.tsx        # Confirmed findings with severity, line/col ranges, code evidence
│   │   │   └── DiagnosisView.tsx       # Root-cause investigation, impact, verified fixes & next steps
│   │   ├── types.ts                    # TypeScript types
│   │   ├── style.css                   # High-contrast engineering UI theme
│   │   ├── App.tsx                     # State orchestrator with cancellation & error sanitization
│   │   └── main.tsx
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts                  # Vite proxy for /api -> http://127.0.0.1:8000
├── .gitignore
├── .env.example
└── README.md
```

---

## Security Model & Sandboxing

1. **Read-Only Inspection**:
   - The agent **never executes uploaded code** (`eval`, `exec`, or `import` of project files is prohibited).
   - Dependencies from uploaded projects are **never installed**.
2. **Path Traversal, Device Names & Symlink Defense**:
   - Every ZIP header entry is validated before extraction.
   - Rejects relative directory traversal sequences (`..`), leading slashes (`/`), and drive letters (`C:`).
   - Rejects Windows reserved device names in every path component case-insensitively (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
   - Rejects path components with trailing dots or spaces (`file.py.`, `file.py `) that could alias on Windows NTFS/FAT without silently rewriting them.
   - Explicitly rejects symbolic link entries via Unix mode metadata (`stat.S_IFLNK`).
   - Verifies target destinations remain strictly within the isolated temporary sandbox (`dest_path.relative_to(target_dir)`).
   - Guarantees zero writes to disk when an archive is rejected.
3. **Archive Bomb & Resource Limit Protections**:
   - Bounded upload size (default: **25 MB**).
   - Uploads are consumed in bounded 64 KB chunks, enforcing limits during transfer and aborting promptly with **HTTP 413 (Content Too Large)**.
   - Extraction limit (default: **60 MB** uncompressed).
   - Maximum file count limit (default: **500 entries**).
   - Single file size limit (default: **10 MB**).
   - High compression ratio defense (default threshold: **100:1**).
4. **Collision Protection, Duplicate Rejection & Safe Error Sanitization**:
   - Uses Unicode NFC normalization for destination paths and Unicode `casefold()` for comparison keys.
   - Detects composed/decomposed collisions (`résumé.py` vs `résumé.py`) and Unicode casefold collisions (`groß.py` vs `GROSS.PY`).
   - Rejects duplicate normalized file paths, case collisions, and file-as-parent conflicts in both entry orders.
   - Error messages are sanitized to prevent leaking host paths, temporary folder names, or stack traces to end users.
5. **Binary & Cache Filtering**:
   - Excludes `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `build`, etc.
   - Detects null-byte binary headers and non-source extensions (`.exe`, `.dll`, `.pyc`, images).

---

## Diagnostic Engine & Local Ollama Truthfulness

- **Strict Provider Honesty**:
  - The application explicitly identifies as **Deterministic Rule-Based (`is_llm_powered: false`)** whenever no real LLM model ran for the diagnosis.
  - Keyword matching, regexes, and template substitutions are **never** labeled as AI or LLMs.
- **Genuine Local Ollama Inference (Zero Cloud Cost & Zero API Spending)**:
  - Default model: **`qwen2.5-coder:1.5b`** running on local endpoint **`http://127.0.0.1:11434`**.
  - **Loopback Security Enforcement**: Accepts only strictly validated local loopback addresses (`127.0.0.1`, `localhost`, `::1`). External URLs, public IPs, LAN addresses, and DNS tricks are strictly rejected to prevent SSRF.
  - **Zero Cloud Transmission**: No source code, findings, or tracebacks are ever sent to external cloud APIs. No API keys or paid accounts required.
  - **Prompt Injection Defense**: Uploaded source code and error messages are treated as untrusted data. The model has NO shell access, NO filesystem write access, and NO tool calling capability.
  - **Bounded Context & Schema Validation**:
    - Context budget: 10 KB excerpt limit, 1024 token generation limit, and bounded 30.0s timeout.
    - Sensitive files (`.env`, credentials, private keys, tokens) are filtered and excluded from model context.
    - Outputs are validated against strict Pydantic schemas. Cited file paths and line ranges are verified against actual project files before presentation.
  - **Explicit User Opt-in**: Local model inference requires explicit user opt-in via the UI checkbox. If disabled, diagnosis defaults safely to offline deterministic rule-based analysis.
  - **Graceful Fallback**: If Ollama is offline, unreachable, or the model is not pulled, the system automatically falls back to rule-based diagnosis without losing deterministic AST/Ruff findings.

---

## Setup & Testing Guide for Local Testing

### Prerequisites
- Python 3.10+ (tested with Python 3.14 on Windows)
- Node.js 18+ and npm
- [Ollama](https://ollama.com/) installed and running locally with `qwen2.5-coder:1.5b` (`ollama pull qwen2.5-coder:1.5b`)
- Windows PowerShell

### 1. Backend Setup & Run Tests

```powershell
# Navigate to the workspace root
cd C:\VU\AI_TESTING_AGENT

# (Optional if not yet created) Create virtual environment
python -m venv backend\venv

# Install backend dependencies
.\backend\venv\Scripts\pip.exe install -r .\backend\requirements-dev.txt

# Run all 129 backend unit & integration tests
.\backend\venv\Scripts\pytest.exe -v
```

### 2. Start the FastAPI Backend Server

```powershell
cd C:\VU\AI_TESTING_AGENT

# Start FastAPI with Uvicorn on port 8000
.\backend\venv\Scripts\uvicorn.exe backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```
*Endpoints:*
- Backend Root: `http://127.0.0.1:8000`
- Swagger Docs: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/api/health`
- Configuration & Limits: `http://127.0.0.1:8000/api/config`

### 3. Frontend Setup & Start Dev Server

Open a second PowerShell window:

```powershell
cd C:\VU\AI_TESTING_AGENT\frontend

# (Optional if not yet installed) Install frontend dependencies
npm install

# Run production build check
npm run build

# Start the Vite development server on port 5173
npm run dev
```
*Frontend UI accessible in your browser at: `http://localhost:5173`*

### 4. Running the In-Memory Sample Verification Script

```powershell
cd C:\VU\AI_TESTING_AGENT
.\backend\venv\Scripts\python.exe backend\verify_sample_project.py
```

---

## Configuration Variables Reference

Configure environment variables in `.env` (or environment):

| Variable Name | Default | Purpose |
|---|---|---|
| `APP_NAME` | `Local AI Testing Agent (Local Ollama)` | Application display name |
| `MAX_UPLOAD_SIZE_BYTES` | `26214400` (25 MB) | Maximum ZIP upload size |
| `MAX_EXTRACTED_SIZE_BYTES` | `62914560` (60 MB) | Maximum unpacked extraction limit |
| `MAX_FILE_COUNT` | `500` | Maximum file entries per archive |
| `RUFF_EXECUTABLE` | *auto-detect* | Custom path to `ruff` binary |
| `LLM_PROVIDER` | `ollama` | `ollama` (default local), `mock` (test), `none` |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama endpoint (strictly loopback) |
| `OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Local Ollama model name |
| `OLLAMA_TIMEOUT_SECONDS` | `30.0` | Maximum request timeout for local inference |
| `OLLAMA_MAX_OUTPUT_TOKENS`| `1024` | Maximum token limit for low-RAM inference |

---

## Verified Capabilities vs Known Limitations

### Verified Capabilities (Tested & Proven)
- ✅ **16-Category Coverage Matrix**: Comprehensive, persistent accounting of testing depth across all required categories (archive validation, syntax, lint, architecture, cross-references, visual risks, accessibility, security, performance, UX flow, and blocked categories).
- ✅ **Multi-Language Static Inspection (Zero Execution)**:
  - **Python**: AST syntax validation, bare excepts, duplicate dict keys, and Ruff 0.17.0 linting.
  - **HTML**: Standard library `html.parser` inspecting doctype, title, responsive viewport meta, image `alt` text (WCAG 1.1.1), button accessible names (WCAG 4.1.2), form-label associations (WCAG 3.3.2), dead link placeholders (`href='#'`), and inline event handlers.
  - **CSS**: Safe deterministic tokenizer checking for fixed-width mobile overflow hazards (`width: 1200px`), `100vw` scrollbar hazards, `:hover` without `:focus` or `:focus-visible` (WCAG 2.4.7), removed outline without focus ring, excessive z-indexes, and duplicate property declarations.
  - **JavaScript / TypeScript**: Lexical pattern scanner identifying `eval()`, `new Function()`, `document.write()`, `.innerHTML` XSS sinks, unhandled promise rejections, empty `catch` blocks, and leftover `debugger;` statements.
  - **Cross-File References & Assets**: Statically verifies that HTML `<link>`, `<script>`, and `<img>` tags resolve to existing local project files; checks CSS `@import` and `url()` targets; checks JS relative imports; detects casing mismatches dangerous on Linux deployments; flags orphaned unreferenced local assets.
  - **Dependencies & Manifests**: Validates `requirements.txt`, `package.json`, and `tsconfig.json`; identifies undeclared third-party imports and unpinned packages.
- ✅ **Local Ollama Inference (qwen2.5-coder:1.5b)**: Tested live on `http://127.0.0.1:11434` with zero cloud calls and zero API spending.
- ✅ **Loopback Security**: Rejects external hosts, LAN IPs, and DNS tricks, restricting Ollama connections exclusively to loopback addresses.
- ✅ **Hardened Sandbox & Host Immunity**: Path traversal (`..`, `/`, `C:`), symlink rejection via Unix metadata, Windows reserved device names, Unicode composed/decomposed collisions, archive bombs, chunked upload limits (HTTP 413).
- ✅ **Zero Uploaded Code Execution**: The agent never executes, imports, installs, or runs tests on uploaded projects on the Windows host.
- ✅ **Interactive 12-Tab QA Report UI**: Executive summary, 16-category coverage matrix, confirmed defects, potential risks/hypotheses, visual & UI risks, accessibility, security, performance, architecture, files & evidence, blocked & skipped checks, and recommended next actions.

### Capabilities Blocked / Not Implemented (Truth in Testing)
- ⛔ **Rendered Browser Visual Inspection**: **BLOCKED / NOT IMPLEMENTED**. Live headless browser rendering is prohibited on the Windows host to prevent arbitrary code execution and requires a verified disposable isolated Linux container sandbox (Docker daemon is not running).
- ⛔ **Screenshot-Based Visual Interpretation**: **BLOCKED / NOT IMPLEMENTED**. Local Ollama model is `qwen2.5-coder:1.5b` (a pure text/code model). Visual screenshot analysis requires a verified multimodal vision model (e.g. `llava`) and captured screenshots.
- ⛔ **Responsive Browser Testing**: **BLOCKED / NOT IMPLEMENTED**. Static layout risks are audited, but live viewport resizing (320px/768px/1280px) and rendered text clipping checks require isolated Playwright container execution.
- ⛔ **Real Interaction & End-to-End Workflow Testing**: **BLOCKED / NOT IMPLEMENTED**. Simulated user clicks, form submissions, and route navigation require live application runtime in an isolated environment.
- ⛔ **Pixel/Image Comparison**: **NOT IMPLEMENTED**. No reference design screenshot was provided, and rendered browser screenshots were not captured.

---

## Architecture of Future Isolated Browser Worker

```
[ Uploaded Project Archive ]
           │
           ▼
[ Analysis Coordinator (Host) ] ── (Static Analyzers: AST, Ruff, HTML, CSS, JS, CrossRef, Manifests)
           │
           │ (Only if Isolated Sandbox Verified: Docker + Non-Root + Dropped Caps + Playwright)
           ▼
[ Disposable Linux Container Sandbox ]
  ├── User: UID 1000:1000 (Non-Root)
  ├── Security: --cap-drop=ALL, --security-opt=no-new-privileges, --read-only rootfs
  ├── Limits: --memory=512m, --cpus=1.0, timeout=60s
  ├── Network: --network=none (or isolated internal bridge)
  ├── Headless Chromium / Playwright
  │     ├── Capture Viewports (375x667, 768x1024, 1280x800, 1920x1080)
  │     ├── Record Console Errors & Failed Network Requests
  │     └── Axe-Core Accessibility DOM Tree Audit
  └── Output Artifacts: Screenshots (PNG), DOM Snapshot, Error Logs
           │
           ▼
[ Local Multimodal Vision Model (e.g. Ollama 'llava') ]
  └── Interprets visual alignment, clipping, spacing, and contrast
```
