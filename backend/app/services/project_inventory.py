"""Project inventory builder for architectural understanding and sensitive-data exclusion."""
import ast
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from backend.app.models.summary import ProjectInventory

ENTRY_POINT_FILENAMES = {
    "main.py", "app.py", "wsgi.py", "asgi.py", "manage.py",
    "server.py", "run.py", "cli.py", "__main__.py"
}

MANIFEST_FILENAMES = {
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock",
    "environment.yml", "environment.yaml", "tox.ini", "ruff.toml"
}

SENSITIVE_PATTERNS = [
    re.compile(r"^\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"^.*secret.*$", re.IGNORECASE),
    re.compile(r"^.*credential.*$", re.IGNORECASE),
    re.compile(r"^.*token.*$", re.IGNORECASE),
    re.compile(r"^id_(rsa|ed25519|dsa|ecdsa)$", re.IGNORECASE),
    re.compile(r"^.*\.(pem|key|pfx|p12|pkcs12)$", re.IGNORECASE),
]

FRAMEWORK_MAP = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "pytest": "Pytest",
    "unittest": "Unittest",
    "pydantic": "Pydantic",
    "click": "Click CLI",
    "typer": "Typer CLI",
    "sqlalchemy": "SQLAlchemy",
    "httpx": "HTTPX",
    "requests": "Requests",
    "celery": "Celery",
    "tornado": "Tornado",
    "aiohttp": "AIOHTTP",
    "starlette": "Starlette",
}


class ProjectInventoryBuilder:
    """Builds a bounded read-only project inventory and filters sensitive files."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()
        self.imported_packages: Set[str] = set()
        self.discovered_routes: List[str] = []

    def build_inventory(self, python_files: List[Path]) -> ProjectInventory:
        self.imported_packages = set()
        self.discovered_routes = []
        entry_points: Set[str] = set()
        frameworks: Set[str] = set()
        test_files: List[str] = []
        manifest_files: List[str] = []
        module_relationships: Dict[str, List[str]] = {}
        excluded_sensitive: List[str] = []

        # Map available python file stems for relative import resolution
        py_relative_map: Dict[str, str] = {}
        for py_path in python_files:
            rel = py_path.relative_to(self.root_dir).as_posix()
            py_relative_map[py_path.stem] = rel
            py_relative_map[rel] = rel

        # 1. Scan filesystem for manifests, tests, and sensitive files
        for current_root, _, files in os.walk(self.root_dir):
            curr_p = Path(current_root)
            for fname in files:
                fpath = curr_p / fname
                rel_path = fpath.relative_to(self.root_dir).as_posix()

                # Check sensitive files
                if self._is_sensitive(fname, fpath):
                    excluded_sensitive.append(rel_path)
                    continue

                # Check manifests
                if fname.lower() in MANIFEST_FILENAMES:
                    manifest_files.append(rel_path)

                # Check test files
                if (
                    fname.startswith("test_")
                    or fname.endswith("_test.py")
                    or "/tests/" in f"/{rel_path}/"
                    or "/test/" in f"/{rel_path}/"
                ):
                    test_files.append(rel_path)

                # Check entry point by name
                if fname.lower() in ENTRY_POINT_FILENAMES:
                    entry_points.add(rel_path)

        # 2. Inspect AST of Python files for entry points, imports, and frameworks
        for py_path in python_files:
            rel_py = py_path.relative_to(self.root_dir).as_posix()
            if rel_py in excluded_sensitive:
                continue

            try:
                code_text = py_path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(code_text, filename=str(py_path))
            except Exception:
                continue

            # Check if __name__ == '__main__'
            if self._has_main_block(tree):
                entry_points.add(rel_py)

            # Analyze imports and route decorators
            imported_internal: List[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top_pkg = alias.name.split(".")[0].lower()
                        self.imported_packages.add(top_pkg)
                        if top_pkg in FRAMEWORK_MAP:
                            frameworks.add(FRAMEWORK_MAP[top_pkg])
                        if alias.name in py_relative_map and py_relative_map[alias.name] != rel_py:
                            imported_internal.append(py_relative_map[alias.name])
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        top_pkg = node.module.split(".")[0].lower()
                        self.imported_packages.add(top_pkg)
                        if top_pkg in FRAMEWORK_MAP:
                            frameworks.add(FRAMEWORK_MAP[top_pkg])
                        if node.module in py_relative_map and py_relative_map[node.module] != rel_py:
                            imported_internal.append(py_relative_map[node.module])
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in node.decorator_list:
                        # Match @app.get("/path"), @router.post("/path"), @app.route("/path")
                        if isinstance(dec, ast.Call):
                            func = dec.func
                            if isinstance(func, ast.Attribute) and func.attr.lower() in ("get", "post", "put", "delete", "patch", "route"):
                                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                                    route_path = dec.args[0].value
                                    self.discovered_routes.append(f"{func.attr.upper()} {route_path}")

            if imported_internal:
                module_relationships[rel_py] = sorted(list(set(imported_internal)))

        return ProjectInventory(
            entry_points=sorted(list(entry_points)),
            framework_indicators=sorted(list(frameworks)),
            test_files=sorted(test_files),
            manifest_files=sorted(manifest_files),
            module_relationships=module_relationships,
            excluded_sensitive_files=sorted(excluded_sensitive),
            context_truncated=False,
            context_size_bytes=0,
            discovered_routes=sorted(list(set(self.discovered_routes)))
        )

    def _is_sensitive(self, filename: str, filepath: Path) -> bool:
        """Determines if a file is sensitive based on name pattern or secret markers."""
        for pattern in SENSITIVE_PATTERNS:
            if pattern.match(filename):
                return True

        # Quick check for raw private keys or credentials without reading large files
        try:
            if filepath.stat().st_size <= 64 * 1024:
                prefix = filepath.read_bytes()[:512]
                if b"PRIVATE KEY" in prefix or b"AWS_SECRET_ACCESS_KEY" in prefix:
                    return True
        except Exception:
            pass

        return False

    def _has_main_block(self, tree: ast.AST) -> bool:
        """Detects if an AST contains `if __name__ == '__main__':`."""
        for node in ast.walk(tree):
            if isinstance(node, ast.If):
                # Check test: __name__ == '__main__'
                if isinstance(node.test, ast.Compare):
                    left = node.test.left
                    if isinstance(left, ast.Name) and left.id == "__name__":
                        for comparator in node.test.comparators:
                            if isinstance(comparator, ast.Constant) and comparator.value == "__main__":
                                return True
        return False

    def build_bounded_context(
        self,
        inventory: ProjectInventory,
        findings: List,
        extracted_frames: List,
        error_desc: Optional[str] = None,
        stack_trace: Optional[str] = None,
        max_bytes: int = 14000,
    ) -> Tuple[Dict, bool, int]:
        """
        Builds a size-bounded, sensitive-data-free context payload for AI investigation.
        Returns:
            Tuple of (context_payload_dict, is_truncated_bool, total_bytes_int)
        """
        excerpts: List[Dict] = []
        already_excerpted_files: Set[str] = set()
        total_bytes = 0
        is_truncated = False

        # Exclude any file marked sensitive
        sensitive_set = set(inventory.excluded_sensitive_files)

        def add_excerpt(rel_path: str, start_l: int, end_l: int, snippet_text: str):
            nonlocal total_bytes, is_truncated
            if rel_path in sensitive_set:
                return

            entry = {
                "file_path": rel_path,
                "line_start": start_l,
                "line_end": end_l,
                "content": snippet_text,
            }
            entry_bytes = len(snippet_text.encode("utf-8"))
            if total_bytes + entry_bytes > max_bytes:
                # Truncate
                remaining = max(0, max_bytes - total_bytes)
                if remaining > 200:
                    entry["content"] = snippet_text[:remaining] + "\n... [TRUNCATED DUE TO SIZE LIMIT]"
                    excerpts.append(entry)
                    total_bytes += len(entry["content"].encode("utf-8"))
                is_truncated = True
                return
            excerpts.append(entry)
            total_bytes += entry_bytes
            already_excerpted_files.add(rel_path)

        # 1. Prioritize Traceback frames
        for frame in extracted_frames:
            if is_truncated:
                break
            frame_file = Path(frame.file_path).as_posix()
            target_path: Optional[Path] = None
            rel_name = None

            # Resolve relative to root_dir
            for cand in self.root_dir.rglob(Path(frame_file).name):
                if cand.is_file():
                    target_path = cand
                    rel_name = cand.relative_to(self.root_dir).as_posix()
                    break

            if target_path and rel_name and rel_name not in already_excerpted_files:
                try:
                    lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    s_line = max(1, frame.line - 10)
                    e_line = min(len(lines), frame.line + 10)
                    snippet = "\n".join(
                        f"{idx:4d} | {lines[idx - 1]}" for idx in range(s_line, e_line + 1)
                    )
                    add_excerpt(rel_name, s_line, e_line, snippet)
                except Exception:
                    pass

        # 2. Prioritize deterministic findings (errors first)
        sorted_findings = sorted(
            findings,
            key=lambda f: (0 if str(f.severity).lower().endswith("error") else 1)
        )
        for f in sorted_findings:
            if is_truncated:
                break
            f_path_str = f.file_path
            if f_path_str in already_excerpted_files or f_path_str in sensitive_set:
                continue

            full_p = self.root_dir / f_path_str
            if full_p.is_file():
                try:
                    lines = full_p.read_text(encoding="utf-8", errors="replace").splitlines()
                    s_line = max(1, f.line - 8)
                    e_line = min(len(lines), f.line + 8)
                    snippet = "\n".join(
                        f"{idx:4d} | {lines[idx - 1]}" for idx in range(s_line, e_line + 1)
                    )
                    add_excerpt(f_path_str, s_line, e_line, snippet)
                except Exception:
                    pass

        # 3. Add Entry Point excerpt if space remains
        for ep in inventory.entry_points:
            if is_truncated or ep in already_excerpted_files:
                continue
            ep_file = self.root_dir / ep
            if ep_file.is_file():
                try:
                    lines = ep_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    e_line = min(len(lines), 35)
                    snippet = "\n".join(
                        f"{idx:4d} | {lines[idx - 1]}" for idx in range(1, e_line + 1)
                    )
                    add_excerpt(ep, 1, e_line, snippet)
                except Exception:
                    pass
                break

        # 4. Add Manifest excerpt if space remains
        for mf in inventory.manifest_files:
            if is_truncated or mf in already_excerpted_files:
                continue
            mf_file = self.root_dir / mf
            if mf_file.is_file():
                try:
                    lines = mf_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    e_line = min(len(lines), 25)
                    snippet = "\n".join(lines[:e_line])
                    add_excerpt(mf, 1, e_line, snippet)
                except Exception:
                    pass
                break

        # Bounded overview payload
        payload = {
            "project_overview": {
                "entry_points": inventory.entry_points,
                "frameworks": inventory.framework_indicators,
                "manifest_files": inventory.manifest_files,
                "test_files": inventory.test_files,
                "module_relationships": inventory.module_relationships,
                "excluded_sensitive_files": inventory.excluded_sensitive_files,
            },
            "user_reported_issue": error_desc or None,
            "runtime_traceback": stack_trace or None,
            "deterministic_findings": [
                {
                    "rule": f.rule,
                    "source": f.source,
                    "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    "file_path": f.file_path,
                    "line": f.line,
                    "description": f.description,
                    "evidence": f.evidence,
                }
                for f in findings[:15]
            ],
            "source_excerpts": excerpts,
            "context_truncated": is_truncated,
            "context_size_bytes": total_bytes,
        }

        return payload, is_truncated, total_bytes

