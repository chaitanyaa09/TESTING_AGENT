"""Safe static cross-file reference and asset analyzer.

Strictly non-executing. Resolves local relative links, script sources,
stylesheet imports, and asset URLs across HTML, CSS, and JS/TS files.
Flags broken local links, missing resources, and orphaned/unreferenced assets.
"""
import posixpath
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


import json

ASSET_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot"
}


class CrossReferenceAnalyzer:
    """Validates cross-file asset paths and relative references without executing code."""

    def __init__(self, sandbox_root: Path, all_project_files: List[Path]):
        self.sandbox_root = sandbox_root.resolve()
        # Build set of normalized posix relative paths
        self.existing_files: Set[str] = set()
        self.existing_files_lower_map: Dict[str, str] = {}
        for p in all_project_files:
            try:
                rel = p.relative_to(self.sandbox_root).as_posix()
                self.existing_files.add(rel)
                self.existing_files_lower_map[rel.lower()] = rel
            except ValueError:
                pass

        self.referenced_assets: Set[str] = set()

        # Track package.json entry points if present
        pkg_json = self.sandbox_root / "package.json"
        if pkg_json.is_file():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
                for k in ("main", "module", "browser", "types", "typings"):
                    val = data.get(k)
                    if isinstance(val, str):
                        resolved = self._resolve_relative_path("package.json", val)
                        if resolved:
                            self.referenced_assets.add(resolved)
                            for ext in (".js", ".ts", ".jsx", ".tsx", ".d.ts"):
                                self.referenced_assets.add(f"{resolved}{ext}")
            except Exception:
                pass

    def analyze_project(
        self,
        html_files: List[Path],
        css_files: List[Path],
        js_files: List[Path]
    ) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Analyze HTML references (<link>, <script>, <img>, <a>)
        for h_file in html_files:
            findings.extend(self._analyze_html_file(h_file))

        # 2. Analyze CSS references (@import, url())
        for c_file in css_files:
            findings.extend(self._analyze_css_file(c_file))

        # 3. Analyze JS/TS relative imports (import ... from './...', require('./...'))
        for j_file in js_files:
            findings.extend(self._analyze_js_file(j_file))

        # 4. Check for orphaned local assets (declared in repo, but never referenced)
        orphaned_findings = self._check_orphaned_assets()
        findings.extend(orphaned_findings)

        return findings

    def _resolve_relative_path(self, source_rel_path: str, target_ref: str) -> Optional[str]:
        """Resolves target_ref relative to the directory of source_rel_path."""
        # Strip query parameters or hashes (?v=123, #hash)
        clean_target = target_ref.split("?")[0].split("#")[0].strip()
        if not clean_target:
            return None

        # Ignore external URLs, protocols, and data URIs
        if clean_target.startswith(("http://", "https://", "//", "data:", "mailto:", "tel:", "javascript:")):
            return None

        # Handle root-relative vs relative
        source_dir = posixpath.dirname(source_rel_path)
        if clean_target.startswith("/"):
            normalized = posixpath.normpath(clean_target.lstrip("/"))
        else:
            normalized = posixpath.normpath(posixpath.join(source_dir, clean_target))

        return normalized

    def _analyze_html_file(self, file_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        try:
            rel_path = file_path.relative_to(self.sandbox_root).as_posix()
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return findings

        lines = content.splitlines()

        # Match <link ... href="...">
        for m in re.finditer(r'<link\b[^>]*\bhref=["\']([^"\']+)["\']', content, re.IGNORECASE):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            f = self._verify_target(rel_path, target, line_num, lines, "Stylesheet / Link", "HTML/BrokenLocalStylesheet")
            if f:
                findings.append(f)

        # Match <script ... src="...">
        for m in re.finditer(r'<script\b[^>]*\bsrc=["\']([^"\']+)["\']', content, re.IGNORECASE):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            f = self._verify_target(rel_path, target, line_num, lines, "Script source", "HTML/BrokenLocalScript")
            if f:
                findings.append(f)

        # Match <img ... src="...">
        for m in re.finditer(r'<img\b[^>]*\bsrc=["\']([^"\']+)["\']', content, re.IGNORECASE):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            f = self._verify_target(rel_path, target, line_num, lines, "Image source", "HTML/BrokenLocalImage")
            if f:
                findings.append(f)

        return findings

    def _analyze_css_file(self, file_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        try:
            rel_path = file_path.relative_to(self.sandbox_root).as_posix()
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return findings

        lines = content.splitlines()

        # Match url(...)
        for m in re.finditer(r'url\s*\(\s*["\']?([^"\'\)\s]+)["\']?\s*\)', content, re.IGNORECASE):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            f = self._verify_target(rel_path, target, line_num, lines, "CSS URL asset", "CSS/BrokenLocalAssetReference")
            if f:
                findings.append(f)

        # Match @import "..."
        for m in re.finditer(r'@import\s+["\']([^"\']+)["\']', content, re.IGNORECASE):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            f = self._verify_target(rel_path, target, line_num, lines, "CSS import", "CSS/BrokenStylesheetImport")
            if f:
                findings.append(f)

        return findings

    def _analyze_js_file(self, file_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        try:
            rel_path = file_path.relative_to(self.sandbox_root).as_posix()
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return findings

        lines = content.splitlines()

        # Match relative imports: from './...' or require('./...')
        import_pattern = re.compile(r'(?:from\s+|require\s*\(\s*)["\'](\.[^"\']+)["\']')
        for m in import_pattern.finditer(content):
            target = m.group(1)
            line_num = content[:m.start()].count("\n") + 1
            resolved = self._resolve_relative_path(rel_path, target)
            if not resolved:
                continue

            # In JS/TS, target might omit extension (.js, .ts, .jsx, .tsx, /index.js)
            candidates = [
                resolved,
                f"{resolved}.js",
                f"{resolved}.ts",
                f"{resolved}.jsx",
                f"{resolved}.tsx",
                f"{resolved}/index.js",
                f"{resolved}/index.ts",
                f"{resolved}/index.jsx",
                f"{resolved}/index.tsx",
            ]

            match_found = False
            for cand in candidates:
                if cand in self.existing_files:
                    self.referenced_assets.add(cand)
                    match_found = True
                    break

            if not match_found:
                snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else ""
                findings.append(Finding(
                    rule="JS/BrokenRelativeImport",
                    source="cross_reference_analyzer",
                    category="cross_reference",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=line_num,
                    end_line=line_num,
                    column=1,
                    end_column=1,
                    component=target,
                    user_impact="Module fails to load at runtime, throwing 'Cannot find module' error.",
                    why_it_matters="Relative imports must resolve to an existing source file or module index in the bundle.",
                    reproduction_steps=f"Inspect import target '{target}' at {rel_path}:{line_num}.",
                    description=f"Broken local module import '{target}'. Target file does not exist in the project.",
                    evidence=snippet[:400],
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix=f"Verify target file path exists relative to {posixpath.dirname(rel_path)}/.",
                    fix_example=f"import ... from './correct-file-name';"
                ))

        return findings

    def _verify_target(
        self,
        source_rel: str,
        target_raw: str,
        line_num: int,
        lines: List[str],
        resource_type: str,
        rule_code: str
    ) -> Optional[Finding]:
        resolved = self._resolve_relative_path(source_rel, target_raw)
        if not resolved:
            return None

        # Check if resolved file exists
        if resolved in self.existing_files:
            self.referenced_assets.add(resolved)
            return None

        # Case-sensitivity check on Windows
        if resolved.lower() in self.existing_files_lower_map:
            actual_case = self.existing_files_lower_map[resolved.lower()]
            self.referenced_assets.add(actual_case)
            snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else ""
            return Finding(
                rule="CrossFile/CaseMismatchAssetPath",
                source="cross_reference_analyzer",
                category="cross_reference",
                finding_type="potential_risk",
                severity=Severity.WARNING,
                file_path=source_rel,
                line=line_num,
                end_line=line_num,
                column=1,
                end_column=1,
                component=target_raw,
                user_impact="Asset loads locally on Windows but fails with 404 on Linux deployment environments.",
                why_it_matters="Windows filesystem is case-insensitive, but Linux production environments are case-sensitive.",
                reproduction_steps=f"Deploy to Linux host and verify '{target_raw}' returns 404.",
                description=f"Path '{target_raw}' differs in casing from actual disk file '{actual_case}'.",
                evidence=snippet[:400],
                confidence=Confidence.HIGH,
                status=FindingStatus.OPEN,
                suggested_fix=f"Change reference to match actual file casing: '{actual_case}'.",
                fix_example=f'src="{actual_case}"'
            )

        # File definitely missing
        snippet = lines[line_num - 1].strip() if 1 <= line_num <= len(lines) else ""
        return Finding(
            rule=rule_code,
            source="cross_reference_analyzer",
            category="cross_reference",
            finding_type="confirmed_defect",
            severity=Severity.ERROR,
            file_path=source_rel,
            line=line_num,
            end_line=line_num,
            column=1,
            end_column=1,
            component=target_raw,
            user_impact=f"{resource_type} fails to load (404 Not Found), resulting in broken visuals or functionality.",
            why_it_matters="Local static assets referenced in markup or stylesheets must exist in the project repository.",
            reproduction_steps=f"Inspect reference '{target_raw}' at {source_rel}:{line_num}.",
            description=f"Broken local reference: {resource_type} '{target_raw}' does not exist in the project (resolved to '{resolved}').",
            evidence=snippet[:400],
            confidence=Confidence.HIGH,
            status=FindingStatus.OPEN,
            suggested_fix=f"Add missing file '{resolved}' or correct the relative path.",
            fix_example=f'href="correct/path/to/{posixpath.basename(resolved)}"'
        )

    def _check_orphaned_assets(self) -> List[Finding]:
        findings: List[Finding] = []
        for file_rel in self.existing_files:
            ext = posixpath.splitext(file_rel)[1].lower()
            if ext in ASSET_EXTENSIONS:
                if file_rel not in self.referenced_assets:
                    # Ignore common root assets like favicon.ico
                    if posixpath.basename(file_rel).lower() in ("favicon.ico", "robots.txt", "sitemap.xml"):
                        continue
                    findings.append(Finding(
                        rule="Assets/UnreferencedLocalAsset",
                        source="cross_reference_analyzer",
                        category="cross_reference",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=file_rel,
                        line=1,
                        end_line=1,
                        column=1,
                        end_column=1,
                        component=file_rel,
                        user_impact="Unused assets bloat the project repository and deployment bundle size.",
                        why_it_matters="Asset is stored in project files but no HTML, CSS, or JS reference was statically detected.",
                        reproduction_steps=f"Search codebase for references to '{file_rel}'.",
                        description=f"Asset '{file_rel}' was discovered in the repository but is not referenced in any project file.",
                        evidence=f"File on disk: {file_rel}"[:400],
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.OPEN,
                        suggested_fix="Delete unused asset if obsolete, or verify dynamic runtime reference.",
                        fix_example="// Remove or reference in markup"
                    ))
        return findings
