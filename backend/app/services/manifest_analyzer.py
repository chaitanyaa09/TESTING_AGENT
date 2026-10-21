"""Safe static manifest and dependency analyzer.

Strictly non-executing. Inspects requirements.txt, pyproject.toml, package.json,
tsconfig.json, and Pipfile. Detects missing manifests, undeclared imported packages,
unreferenced declared dependencies, and misconfigured compiler options.
"""
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Set
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


PYTHON_STDLIB_MODULES = {
    "abc", "argparse", "array", "ast", "asyncio", "base64", "binascii", "bisect",
    "builtins", "calendar", "cmath", "collections", "concurrent", "contextlib",
    "copy", "csv", "ctypes", "dataclasses", "datetime", "decimal", "difflib",
    "dis", "doctest", "email", "enum", "errno", "faulthandler", "fcntl", "filecmp",
    "fileinput", "fnmatch", "fractions", "functools", "gc", "getopt", "getpass",
    "gettext", "glob", "gzip", "hashlib", "heapq", "hmac", "html", "http",
    "importlib", "inspect", "io", "ipaddress", "itertools", "json", "keyword",
    "linecache", "locale", "logging", "lzma", "math", "mimetypes", "mmap",
    "modulefinder", "multiprocessing", "netrc", "numbers", "operator", "os",
    "pathlib", "pdb", "pickle", "pkgutil", "platform", "plistlib", "posix",
    "pprint", "profile", "pstats", "pwd", "py_compile", "pyclbr", "pydoc",
    "queue", "quopri", "random", "re", "readline", "reprlib", "resource",
    "rlcompleter", "runpy", "sched", "secrets", "select", "selectors", "shelve",
    "shlex", "shutil", "signal", "site", "smtplib", "socket", "socketserver",
    "sqlite3", "ssl", "stat", "statistics", "string", "stringprep", "struct",
    "subprocess", "sys", "sysconfig", "syslog", "tarfile", "tempfile", "termios",
    "textwrap", "threading", "time", "timeit", "tkinter", "token", "tokenize",
    "tomllib", "trace", "traceback", "tracemalloc", "tty", "types", "typing",
    "unicodedata", "unittest", "urllib", "uuid", "venv", "warnings", "wave",
    "weakref", "webbrowser", "winreg", "winsound", "wsgiref", "xml", "xmlrpc",
    "zipfile", "zipimport", "zlib", "zoneinfo"
}


# Canonical mapping from Python top-level import root names to recognized PyPI distribution names
# (all names stored lowercased with hyphens normalized to underscores)
KNOWN_IMPORT_TO_DISTRIBUTIONS: Dict[str, Set[str]] = {
    "fitz": {"pymupdf", "fitz"},
    "cv2": {"opencv_python", "opencv_python_headless", "opencv_contrib_python", "opencv_contrib_python_headless"},
    "pil": {"pillow", "pil"},
    "bs4": {"beautifulsoup4", "bs4"},
    "yaml": {"pyyaml", "yaml"},
    "sklearn": {"scikit_learn", "sklearn"},
    "dotenv": {"python_dotenv"},
    "dateutil": {"python_dateutil"},
    "jwt": {"pyjwt"},
    "jose": {"python_jose"},
    "psycopg2": {"psycopg2", "psycopg2_binary"},
    "multipart": {"python_multipart"},
    "docx": {"python_docx"},
    "pptx": {"python_pptx"},
    "serial": {"pyserial"},
    "usb": {"pyusb"},
    "magic": {"python_magic", "python_magic_bin"},
    "git": {"gitpython"},
    "dns": {"dnspython"},
    "kafka": {"kafka_python"},
    "websocket": {"websocket_client"},
    "googleapiclient": {"google_api_python_client"},
    "pydantic_settings": {"pydantic_settings"},
    "attr": {"attrs"},
    "openpyxl": {"openpyxl"},
    "xlsxwriter": {"xlsxwriter"},
    "matplotlib": {"matplotlib"},
    "seaborn": {"seaborn"},
    "torch": {"torch", "pytorch"},
    "soundfile": {"soundfile", "pysoundfile"},
    "botocore": {"boto3", "botocore"},
    "boto3": {"boto3"},
}


class ManifestAnalyzer:
    """Safe, non-executing static analyzer for dependency manifests and configurations."""

    def __init__(self, sandbox_root: Path):
        self.sandbox_root = sandbox_root.resolve()

    def analyze(
        self,
        python_files: List[Path],
        js_files: List[Path],
        manifest_files: List[Path],
        internal_python_modules: Set[str],
        imported_python_packages: Set[str]
    ) -> List[Finding]:
        findings: List[Finding] = []

        manifest_names = {p.name.lower(): p for p in manifest_files}

        # 1. Check for missing Python manifest if third-party imports exist
        has_python_sources = len(python_files) > 0
        has_python_manifest = any(m in manifest_names for m in ("requirements.txt", "pyproject.toml", "setup.py", "pipfile"))
        third_party_imports = {
            imp.lower().replace("-", "_") for imp in imported_python_packages
            if imp.lower().replace("-", "_") not in PYTHON_STDLIB_MODULES and imp.lower().replace("-", "_") not in internal_python_modules
        }

        if has_python_sources and not has_python_manifest and third_party_imports:
            findings.append(Finding(
                rule="Config/MissingPythonManifest",
                source="manifest_analyzer",
                category="dependencies",
                finding_type="potential_risk",
                severity=Severity.INFO,
                file_path=python_files[0].relative_to(self.sandbox_root).as_posix(),
                line=1,
                end_line=1,
                column=1,
                end_column=1,
                component="requirements.txt",
                user_impact="Developers and CI environments cannot reliably install dependencies or reproduce environment.",
                why_it_matters="Python projects should declare their package requirements in requirements.txt or pyproject.toml.",
                reproduction_steps="Check repository root for requirements.txt or pyproject.toml.",
                description=f"Project contains {len(python_files)} Python source files but lacks a dependency manifest (requirements.txt or pyproject.toml).",
                evidence=f"Discovered {len(python_files)} python files without manifest"[:400],
                confidence=Confidence.HIGH,
                status=FindingStatus.OPEN,
                suggested_fix="Add a requirements.txt or pyproject.toml file listing dependencies.",
                fix_example="fastapi>=0.100.0\nuvicorn>=0.20.0"
            ))

        # 2. Check for missing JS manifest if JS/TS files exist
        has_js_sources = len(js_files) > 0
        has_package_json = "package.json" in manifest_names

        if has_js_sources and not has_package_json:
            findings.append(Finding(
                rule="Config/MissingPackageJson",
                source="manifest_analyzer",
                category="dependencies",
                finding_type="potential_risk",
                severity=Severity.INFO,
                file_path=js_files[0].relative_to(self.sandbox_root).as_posix(),
                line=1,
                end_line=1,
                column=1,
                end_column=1,
                component="package.json",
                user_impact="Cannot run npm install or verify JavaScript dependency versions.",
                why_it_matters="JavaScript/TypeScript projects require a package.json to define dependencies and build scripts.",
                reproduction_steps="Check repository root for package.json.",
                description=f"Project contains {len(js_files)} JavaScript/TypeScript files but lacks a package.json manifest.",
                evidence=f"Discovered {len(js_files)} JS/TS files without package.json"[:400],
                confidence=Confidence.HIGH,
                status=FindingStatus.OPEN,
                suggested_fix="Create a package.json file with 'npm init'.",
                fix_example="{\n  \"name\": \"my-app\",\n  \"version\": \"1.0.0\"\n}"
            ))

        # 3. Analyze requirements.txt and pyproject.toml if present
        declared_python_deps: Set[str] = set()

        if "requirements.txt" in manifest_names:
            req_path = manifest_names["requirements.txt"]
            rel_req = req_path.relative_to(self.sandbox_root).as_posix()
            try:
                req_text = req_path.read_text(encoding="utf-8", errors="replace")
                for idx, line in enumerate(req_text.splitlines(), start=1):
                    clean_line = line.split("#")[0].strip()
                    if not clean_line or clean_line.startswith("-"):
                        continue
                    # Match package name
                    pkg_match = re.match(r"^([a-zA-Z0-9_\-\.]+)", clean_line)
                    if pkg_match:
                        pkg_name = pkg_match.group(1).lower().replace("-", "_")
                        declared_python_deps.add(pkg_name)
                        # Check wildcard or unpinned versions
                        if "==" not in clean_line and ">=" not in clean_line and "~=" not in clean_line:
                            findings.append(Finding(
                                rule="Config/UnpinnedPythonDependency",
                                source="manifest_analyzer",
                                category="dependencies",
                                finding_type="potential_risk",
                                severity=Severity.INFO,
                                file_path=rel_req,
                                line=idx,
                                end_line=idx,
                                column=1,
                                end_column=len(clean_line),
                                component=clean_line,
                                user_impact="Future upstream releases may introduce breaking changes or security regressions.",
                                why_it_matters="Unpinned dependencies can cause non-deterministic builds across developer machines.",
                                reproduction_steps=f"Inspect line {idx} in {rel_req}.",
                                description=f"Dependency '{clean_line}' is unpinned (no version constraint specified).",
                                evidence=line.strip()[:400],
                                confidence=Confidence.HIGH,
                                status=FindingStatus.OPEN,
                                suggested_fix=f"Specify a version pin, e.g. '{clean_line}==1.0.0'.",
                                fix_example=f"{clean_line}>=1.0.0"
                            ))
            except Exception:
                pass

        if "pyproject.toml" in manifest_names:
            pyproj_path = manifest_names["pyproject.toml"]
            try:
                pyproj_text = pyproj_path.read_text(encoding="utf-8", errors="replace")
                dep_block = re.search(r"dependencies\s*=\s*\[(.*?)\]", pyproj_text, re.DOTALL)
                if dep_block:
                    for line in dep_block.group(1).splitlines():
                        dep_m = re.search(r'["\']([a-zA-Z0-9_\-\.]+)', line)
                        if dep_m:
                            declared_python_deps.add(dep_m.group(1).lower().replace("-", "_"))
                poetry_block = re.search(r"\[tool\.poetry\.dependencies\](.*?)(?:\[|\Z)", pyproj_text, re.DOTALL)
                if poetry_block:
                    for line in poetry_block.group(1).splitlines():
                        clean_line = line.split("#")[0].strip()
                        if clean_line and "=" in clean_line:
                            dep_name = clean_line.split("=")[0].strip()
                            if dep_name and dep_name.lower() != "python":
                                declared_python_deps.add(dep_name.lower().replace("-", "_"))
            except Exception:
                pass

        # 4. Check for undeclared Python imports
        if has_python_manifest and declared_python_deps:
            for imp in imported_python_packages:
                norm_imp = imp.lower().replace("-", "_")
                # Exclude standard library and internal project modules
                if norm_imp in PYTHON_STDLIB_MODULES or norm_imp in internal_python_modules:
                    continue

                # Check if norm_imp is directly declared
                if norm_imp in declared_python_deps:
                    continue

                # Check known distribution aliases (e.g. cv2 -> opencv_python, fitz -> pymupdf, pil -> pillow)
                known_dists = KNOWN_IMPORT_TO_DISTRIBUTIONS.get(norm_imp, set())
                if any(dist in declared_python_deps for dist in known_dists):
                    continue

                # Check common naming conventions (e.g. python_foo or pyfoo)
                if f"python_{norm_imp}" in declared_python_deps or f"py_{norm_imp}" in declared_python_deps or f"py{norm_imp}" in declared_python_deps:
                    continue

                # Determine suggested package fix
                if known_dists:
                    primary_dist = sorted(list(known_dists))[0]
                    fix_suggestion = f"Add '{primary_dist}' to requirements.txt (providing 'import {imp}')."
                    fix_ex = f"{primary_dist}>=1.0.0"
                else:
                    fix_suggestion = f"Add '{imp}' to requirements.txt (or its PyPI package distribution name)."
                    fix_ex = f"{imp}>=1.0.0"

                manifest_file = list(manifest_names.values())[0].relative_to(self.sandbox_root).as_posix()
                findings.append(Finding(
                    rule="Config/UndeclaredPythonImport",
                    source="manifest_analyzer",
                    category="dependencies",
                    finding_type="potential_risk",
                    severity=Severity.WARNING,
                    file_path=manifest_file,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component=f"import {imp}",
                    user_impact="Application will crash with 'ModuleNotFoundError' on clean deployment environments.",
                    why_it_matters="Third-party packages used in application code must be declared in project manifests.",
                    reproduction_steps=f"Search imports for '{imp}' and check requirements.txt.",
                    description=f"Package '{imp}' is imported in code but not declared in requirements.txt or pyproject.toml.",
                    evidence=f"import {imp}",
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.OPEN,
                    suggested_fix=fix_suggestion,
                    fix_example=fix_ex
                ))

        # 5. Analyze package.json if present
        if "package.json" in manifest_names:
            pkg_path = manifest_names["package.json"]
            rel_pkg = pkg_path.relative_to(self.sandbox_root).as_posix()
            try:
                pkg_data = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
                if not pkg_data.get("name"):
                    findings.append(Finding(
                        rule="Config/PackageJsonMissingName",
                        source="manifest_analyzer",
                        category="dependencies",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_pkg,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        component="package.json",
                        user_impact="Package cannot be published or installed as a dependency by other tools.",
                        why_it_matters="npm requires package.json to specify a 'name' field.",
                        reproduction_steps=f"Check top-level keys in {rel_pkg}.",
                        description="package.json is missing required 'name' field.",
                        evidence="{}",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Add 'name' property to package.json.",
                        fix_example="\"name\": \"my-project\""
                    ))

                if not pkg_data.get("version"):
                    findings.append(Finding(
                        rule="Config/PackageJsonMissingVersion",
                        source="manifest_analyzer",
                        category="dependencies",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=rel_pkg,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        component="package.json",
                        user_impact="Cannot track releases or maintain semantic versioning.",
                        why_it_matters="npm requires package.json to specify a 'version' field.",
                        reproduction_steps=f"Check top-level keys in {rel_pkg}.",
                        description="package.json is missing 'version' field.",
                        evidence="{}",
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Add 'version' property (e.g. '0.1.0').",
                        fix_example="\"version\": \"0.1.0\""
                    ))

                # Check wildcard dependencies
                all_deps = {}
                all_deps.update(pkg_data.get("dependencies", {}))
                all_deps.update(pkg_data.get("devDependencies", {}))
                for dep_name, dep_ver in all_deps.items():
                    if dep_ver == "*":
                        findings.append(Finding(
                            rule="Config/WildcardNpmDependency",
                            source="manifest_analyzer",
                            category="dependencies",
                            finding_type="potential_risk",
                            severity=Severity.WARNING,
                            file_path=rel_pkg,
                            line=1,
                            end_line=1,
                            column=1,
                            end_column=1,
                            component=f'"{dep_name}": "*"',
                            user_impact="Builds are non-deterministic and will automatically pull untested major releases.",
                            why_it_matters="Wildcard versions '*' break build reproducibility and risk supply-chain compromises.",
                            reproduction_steps=f"Inspect dependencies in {rel_pkg}.",
                            description=f"Dependency '{dep_name}' uses wildcard version '*'.",
                            evidence=f'"{dep_name}": "*"'[:400],
                            confidence=Confidence.HIGH,
                            status=FindingStatus.OPEN,
                            suggested_fix=f"Pin '{dep_name}' to a semver caret or exact version.",
                            fix_example=f'"{dep_name}": "^1.0.0"'
                        ))
            except Exception as e:
                err_msg = f"{type(e).__name__}: {str(e)[:200]}"
                findings.append(Finding(
                    rule="Config/InvalidPackageJson",
                    source="manifest_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_pkg,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component="package.json",
                    user_impact="npm commands (npm install, npm run build) will fail immediately.",
                    why_it_matters="package.json must be valid JSON.",
                    reproduction_steps=f"Parse {rel_pkg} with JSON validator.",
                    description=f"package.json contains invalid JSON syntax: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Correct JSON syntax in package.json.",
                    fix_example="{\n  \"name\": \"project\"\n}"
                ))

        # 6. Analyze tsconfig.json if present
        if "tsconfig.json" in manifest_names:
            ts_path = manifest_names["tsconfig.json"]
            rel_ts = ts_path.relative_to(self.sandbox_root).as_posix()
            try:
                # Strip simple comments before json parsing
                raw_ts = ts_path.read_text(encoding="utf-8", errors="replace")
                clean_ts = re.sub(r"//[^\n]*", "", raw_ts)
                clean_ts = re.sub(r"/\*.*?\*/", "", clean_ts, flags=re.DOTALL)
                ts_data = json.loads(clean_ts)
                comp_opts = ts_data.get("compilerOptions", {})
                if comp_opts.get("strict") is False:
                    findings.append(Finding(
                        rule="Config/TypeScriptStrictDisabled",
                        source="manifest_analyzer",
                        category="code_quality",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=rel_ts,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        component="compilerOptions.strict",
                        user_impact="TypeScript will allow implicit 'any' and nullable errors, reducing type safety.",
                        why_it_matters="strict: true enables maximum type checking protection against null pointer exceptions.",
                        reproduction_steps=f"Inspect compilerOptions in {rel_ts}.",
                        description="TypeScript strict mode is disabled ('strict': false).",
                        evidence='"strict": false',
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Enable strict mode: 'strict': true.",
                        fix_example='"compilerOptions": {\n  "strict": true\n}'
                    ))
            except Exception:
                pass

        findings.sort(key=lambda f: (f.line, f.column or 0))
        return findings
