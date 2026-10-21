"""Project scanner for safe multi-language file categorization and project tree generation."""
import os
from pathlib import Path
from typing import Dict, List, Tuple
from backend.app.models.summary import FileMetadata, ProjectSummary

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "ENV",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "coverage",
    ".tox",
}

BINARY_EXECUTABLE_EXTENSIONS = {
    ".pyc", ".pyo", ".pyd", ".exe", ".dll", ".so", ".dylib", ".bin",
    ".zip", ".tar", ".gz", ".7z", ".rar",
    ".pdf", ".db", ".sqlite", ".sqlite3"
}

ASSET_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg",
    ".woff", ".woff2", ".ttf", ".eot"
}

PYTHON_EXTENSIONS = {".py", ".pyi"}
HTML_EXTENSIONS = {".html", ".htm", ".jinja", ".jinja2", ".j2"}
CSS_EXTENSIONS = {".css", ".scss", ".less"}
JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
JSON_EXTENSIONS = {".json", ".yaml", ".yml", ".toml"}
MANIFEST_FILENAMES = {
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "setup.py", "setup.cfg", "pipfile", "pipfile.lock",
    "package.json", "package-lock.json", "tsconfig.json", "environment.yml"
}


def is_binary_file(file_path: Path) -> bool:
    """Checks if a file is likely binary by checking for null bytes in the first 1024 bytes."""
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(1024)
            return b"\x00" in chunk
    except Exception:
        return True


class ProjectScanner:
    """Scans extracted project files, categorizing Python, HTML, CSS, JS/TS, JSON, manifests, and assets."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()
        self.python_files: List[Path] = []
        self.html_files: List[Path] = []
        self.css_files: List[Path] = []
        self.js_files: List[Path] = []
        self.json_files: List[Path] = []
        self.manifest_files: List[Path] = []
        self.asset_files: List[Path] = []
        self.all_project_files: List[Path] = []

    def scan(self) -> Tuple[ProjectSummary, List[Path]]:
        """
        Scans all files within root_dir.
        Returns:
            Tuple of (ProjectSummary, list of analyzed python Path objects)
        """
        total_extracted = 0
        total_size = 0
        self.python_files = []
        self.html_files = []
        self.css_files = []
        self.js_files = []
        self.json_files = []
        self.manifest_files = []
        self.asset_files = []
        self.all_project_files = []

        supported_relative: List[str] = []
        ignored_list: List[Dict[str, str]] = []
        analyzed_relative: List[str] = []
        unsupported_list: List[Dict[str, str]] = []

        # Tree structure root
        tree_root: Dict[str, Dict] = {"name": "root", "type": "directory", "children": {}}

        for current_root, dirs, files in os.walk(self.root_dir):
            curr_path = Path(current_root)
            rel_dir = curr_path.relative_to(self.root_dir)

            # Prune ignored directories in-place
            dirs_to_prune = [d for d in dirs if d in IGNORED_DIRS or d.endswith(".egg-info")]
            for d in dirs_to_prune:
                dirs.remove(d)
                rel_ignored_dir = (rel_dir / d).as_posix()
                ignored_list.append({
                    "path": rel_ignored_dir,
                    "reason": "Excluded directory (dependency/build/cache/vcs)"
                })

            for filename in files:
                file_path = curr_path / filename
                self.all_project_files.append(file_path)
                total_extracted += 1
                try:
                    file_size = file_path.stat().st_size
                except OSError:
                    file_size = 0
                total_size += file_size

                rel_file_path = file_path.relative_to(self.root_dir).as_posix()
                ext = file_path.suffix.lower()
                fname_lower = filename.lower()

                # 1. Truly ignored binary files
                if ext in BINARY_EXECUTABLE_EXTENSIONS:
                    ignored_list.append({
                        "path": rel_file_path,
                        "reason": f"Binary executable or archive ({ext})"
                    })
                    self._add_to_tree(tree_root, rel_file_path, "ignored", file_size)
                    continue

                # 2. Static asset files (images, fonts)
                if ext in ASSET_EXTENSIONS:
                    self.asset_files.append(file_path)
                    self._add_to_tree(tree_root, rel_file_path, "asset", file_size)
                    continue

                # 3. Check for binary content
                if is_binary_file(file_path):
                    ignored_list.append({
                        "path": rel_file_path,
                        "reason": "Binary content detected"
                    })
                    self._add_to_tree(tree_root, rel_file_path, "ignored", file_size)
                    continue

                # 4. Manifest files
                if fname_lower in MANIFEST_FILENAMES:
                    self.manifest_files.append(file_path)

                # 5. Language categorizations
                if ext in PYTHON_EXTENSIONS:
                    self.python_files.append(file_path)
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "python", file_size)
                elif ext in HTML_EXTENSIONS:
                    self.html_files.append(file_path)
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "html", file_size)
                elif ext in CSS_EXTENSIONS:
                    self.css_files.append(file_path)
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "css", file_size)
                elif ext in JS_EXTENSIONS:
                    self.js_files.append(file_path)
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "javascript", file_size)
                elif ext in JSON_EXTENSIONS:
                    self.json_files.append(file_path)
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "json", file_size)
                elif fname_lower in MANIFEST_FILENAMES:
                    supported_relative.append(rel_file_path)
                    analyzed_relative.append(rel_file_path)
                    self._add_to_tree(tree_root, rel_file_path, "manifest", file_size)
                else:
                    unsupported_list.append({
                        "path": rel_file_path,
                        "reason": f"Unsupported file type ({ext or 'no extension'})"
                    })
                    self._add_to_tree(tree_root, rel_file_path, "other", file_size)

        summary = ProjectSummary(
            total_files_extracted=total_extracted,
            total_size_bytes=total_size,
            python_files_count=len(self.python_files),
            html_files_count=len(self.html_files),
            css_files_count=len(self.css_files),
            js_files_count=len(self.js_files),
            json_files_count=len(self.json_files),
            manifest_files_count=len(self.manifest_files),
            ignored_files_count=len(ignored_list),
            supported_files=sorted(supported_relative),
            ignored_files=ignored_list,
            file_tree=self._format_tree(tree_root),
            analyzed_files=sorted(analyzed_relative),
            unsupported_files=unsupported_list,
            discovered_pages=[p.relative_to(self.root_dir).as_posix() for p in self.html_files],
            discovered_stylesheets=[p.relative_to(self.root_dir).as_posix() for p in self.css_files],
            discovered_scripts=[p.relative_to(self.root_dir).as_posix() for p in self.js_files],
            discovered_assets=[p.relative_to(self.root_dir).as_posix() for p in self.asset_files]
        )

        return summary, self.python_files

    def _add_to_tree(self, root: Dict, rel_path: str, file_type: str, size: int) -> None:
        parts = rel_path.split("/")
        current = root
        for i, part in enumerate(parts):
            if i == len(parts) - 1:
                current["children"][part] = {
                    "name": part,
                    "type": "file",
                    "file_type": file_type,
                    "path": rel_path,
                    "size": size,
                }
            else:
                if part not in current["children"]:
                    current["children"][part] = {
                        "name": part,
                        "type": "directory",
                        "children": {}
                    }
                current = current["children"][part]

    def _format_tree(self, node: Dict) -> Dict:
        """Converts child dictionaries to sorted lists for easy frontend rendering."""
        if node.get("type") == "directory":
            children_dict = node.get("children", {})
            sorted_children = sorted(
                [self._format_tree(child) for child in children_dict.values()],
                key=lambda x: (0 if x["type"] == "directory" else 1, x["name"].lower())
            )
            return {
                "name": node["name"],
                "type": "directory",
                "children": sorted_children
            }
        return node
