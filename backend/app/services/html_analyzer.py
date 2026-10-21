"""Safe static HTML analyzer using standard library html.parser.

Strictly non-executing. Inspects HTML structure, accessibility (WCAG),
form-label associations, semantic problems, responsive viewport metadata,
and link targets.
"""
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr"
}


class SafeHTMLParser(HTMLParser):
    """Custom parser tracking line positions, open tags, element IDs, and attributes."""

    def __init__(self, raw_html: str, file_path: str):
        super().__init__(convert_charrefs=True)
        self.raw_html = raw_html
        self.file_path = file_path
        self.lines = raw_html.splitlines()
        self.findings: List[Finding] = []

        # Tracking state
        self.has_doctype = bool(re.search(r"<!DOCTYPE\s+html", raw_html, re.IGNORECASE))
        self.seen_ids: Dict[str, int] = {}
        self.seen_tags: Set[str] = set()
        self.has_viewport = False
        self.has_title = False
        self.html_has_lang = False
        self.labels_for: Set[str] = set()
        self.form_inputs: List[Dict] = []
        self.tag_stack: List[Tuple[str, int, int]] = []  # (tag, line, col)
        self.current_button: Optional[Dict] = None

    def get_line_snippet(self, line_num: int) -> str:
        if 1 <= line_num <= len(self.lines):
            return self.lines[line_num - 1].strip()[:400]
        return ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        tag_lower = tag.lower()
        self.seen_tags.add(tag_lower)
        attr_dict: Dict[str, str] = {k.lower(): (v or "") for k, v in attrs}
        line, col = self.getpos()
        col_1idx = col + 1

        # Check duplicate element ID
        elem_id = attr_dict.get("id")
        if elem_id:
            if elem_id in self.seen_ids:
                prev_line = self.seen_ids[elem_id]
                self.findings.append(Finding(
                    rule="HTML/DuplicateID",
                    source="html_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=self.file_path,
                    line=line,
                    column=col_1idx,
                    component=f"<{tag_lower} id=\"{elem_id}\">",
                    user_impact="DOM element lookups (document.getElementById, label for) will behave unpredictably or fail.",
                    why_it_matters="HTML specification requires IDs to be document-unique. Duplicate IDs break assistive tech navigation and CSS/JS targeting.",
                    reproduction_steps=f"Inspect document for element with id='{elem_id}' at line {line} and previous declaration at line {prev_line}.",
                    description=f"Duplicate element id '{elem_id}' detected (previously defined at line {prev_line}).",
                    evidence=self.get_line_snippet(line),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix=f"Change id='{elem_id}' to a document-unique identifier.",
                    fix_example=f"<{tag_lower} id=\"{elem_id}-{line}\">"
                ))
            else:
                self.seen_ids[elem_id] = line

        # Check html tag lang attribute
        if tag_lower == "html":
            if ("lang" in attr_dict and attr_dict["lang"].strip()) or ("xml:lang" in attr_dict and attr_dict["xml:lang"].strip()):
                self.html_has_lang = True

        # Check meta viewport
        if tag_lower == "meta":
            if attr_dict.get("name", "").lower() == "viewport":
                self.has_viewport = True

        # Check title
        if tag_lower == "title":
            self.has_title = True

        # Track labels
        if tag_lower == "label":
            for_val = attr_dict.get("for")
            if for_val:
                self.labels_for.add(for_val)

        # Accessibility: Image alt attribute
        if tag_lower == "img":
            if self.current_button:
                alt_text = (attr_dict.get("alt") or "").strip()
                if alt_text:
                    self.current_button["text_content"] += alt_text
            if "alt" not in attr_dict:
                self.findings.append(Finding(
                    rule="HTML/MissingImageAlt",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=line,
                    column=col_1idx,
                    component="<img>",
                    user_impact="Screen reader users hear file URLs instead of meaningful image descriptions.",
                    why_it_matters="WCAG 2.1 Success Criterion 1.1.1 requires all non-text content to have a text alternative.",
                    reproduction_steps="Run an accessibility inspector or screen reader on this image element.",
                    description="<img> element is missing an 'alt' attribute.",
                    evidence=self.get_line_snippet(line),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add a descriptive alt attribute, or alt='' if purely decorative.",
                    fix_example=f"<img src=\"{attr_dict.get('src', '...')}\" alt=\"Descriptive label\">"
                ))

        # Accessibility: Buttons
        if tag_lower == "button":
            self.current_button = {
                "line": line,
                "col": col_1idx,
                "has_aria_label": bool(attr_dict.get("aria-label") or attr_dict.get("aria-labelledby") or attr_dict.get("title")),
                "text_content": ""
            }

        # Accessibility & UX: Form controls
        if tag_lower in ("input", "textarea", "select"):
            input_type = attr_dict.get("type", "text").lower()
            if input_type not in ("hidden", "submit", "reset", "button", "image"):
                inside_label = any(t[0] == "label" for t in self.tag_stack)
                self.form_inputs.append({
                    "tag": tag_lower,
                    "id": elem_id,
                    "name": attr_dict.get("name"),
                    "aria_label": bool(attr_dict.get("aria-label") or attr_dict.get("aria-labelledby") or attr_dict.get("title") or attr_dict.get("placeholder")),
                    "inside_label": inside_label,
                    "line": line,
                    "col": col_1idx,
                    "snippet": self.get_line_snippet(line)
                })

        # Links: Check href
        if tag_lower == "a":
            href = attr_dict.get("href")
            if href is not None:
                trimmed = href.strip()
                if trimmed == "#":
                    self.findings.append(Finding(
                        rule="HTML/DeadLinkPlaceholder",
                        source="html_analyzer",
                        category="code_quality",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=self.file_path,
                        line=line,
                        column=col_1idx,
                        component="<a>",
                        user_impact="Clicking anchor scrolls to top of page instead of performing expected action.",
                        why_it_matters="Using href='#' for clickable actions disrupts browser history and accessibility if not handled.",
                        reproduction_steps=f"Click the link at {self.file_path}:{line}.",
                        description="Anchor <a> uses empty placeholder href='#' instead of a valid route or <button> element.",
                        evidence=self.get_line_snippet(line),
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.OPEN,
                        suggested_fix="Use a <button type='button'> for interactive actions, or specify a valid route URL.",
                        fix_example="<button type=\"button\" class=\"link-btn\">Action</button>"
                    ))
                elif trimmed.lower().startswith("javascript:"):
                    self.findings.append(Finding(
                        rule="HTML/JavascriptHref",
                        source="html_analyzer",
                        category="security",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=self.file_path,
                        line=line,
                        column=col_1idx,
                        component="<a>",
                        user_impact="Violates strict Content Security Policy (CSP) and poses script execution risks.",
                        why_it_matters="'javascript:' pseudoprotocol URLs in href are an archaic, insecure pattern that blocks CSP enforcement.",
                        reproduction_steps=f"Inspect anchor href at {self.file_path}:{line}.",
                        description="Anchor <a> uses dangerous 'javascript:' pseudoprotocol in href attribute.",
                        evidence=self.get_line_snippet(line),
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Replace with standard DOM event listeners in JS or a button.",
                        fix_example="<button type=\"button\" id=\"action-btn\">Action</button>"
                    ))

        # Security & Quality: Inline event handlers
        for attr_name in attr_dict:
            if attr_name.startswith("on") and len(attr_name) > 2:
                self.findings.append(Finding(
                    rule="HTML/InlineEventHandler",
                    source="html_analyzer",
                    category="security",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=line,
                    column=col_1idx,
                    component=f"<{tag_lower} {attr_name}=...>",
                    user_impact="Inline JavaScript violates CSP unsafe-inline directives and mixes presentation with behavior.",
                    why_it_matters="Inline handlers complicate debugging, prevent automated testing, and increase XSS vulnerability surface.",
                    reproduction_steps=f"Inspect tag <{tag_lower}> for attribute '{attr_name}' at line {line}.",
                    description=f"Inline event handler '{attr_name}' detected on <{tag_lower}> tag.",
                    evidence=self.get_line_snippet(line),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Attach event listeners via addEventListener() in external script files.",
                    fix_example="element.addEventListener('click', handler);"
                ))

        # Semantic/Accessibility: Clickable divs without role or keyboard access
        if tag_lower in ("div", "span") and any(a.startswith("on") for a in attr_dict):
            has_role = bool(attr_dict.get("role"))
            has_tabindex = "tabindex" in attr_dict
            if not (has_role and has_tabindex):
                self.findings.append(Finding(
                    rule="HTML/NonSemanticClickableElement",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=line,
                    column=col_1idx,
                    component=f"<{tag_lower}>",
                    user_impact="Keyboard-only users cannot focus or trigger this interactive element.",
                    why_it_matters="Non-semantic elements with click handlers lack implicit keyboard focus and assistive technology announcements.",
                    reproduction_steps="Attempt to navigate to this element using the Tab key.",
                    description=f"Interactive <{tag_lower}> element lacks role='button' and tabindex for keyboard accessibility.",
                    evidence=self.get_line_snippet(line),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Replace <{tag_lower}> with a semantic <button> or add role='button' and tabindex='0'.",
                    fix_example="<button type=\"button\">Action</button>"
                ))

        if tag_lower not in VOID_ELEMENTS:
            self.tag_stack.append((tag_lower, line, col_1idx))

    def handle_data(self, data: str):
        if self.current_button:
            self.current_button["text_content"] += data.strip()

    def handle_endtag(self, tag: str):
        tag_lower = tag.lower()

        # Check button accessibility on close
        if tag_lower == "button" and self.current_button:
            btn = self.current_button
            if not btn["has_aria_label"] and not btn["text_content"]:
                self.findings.append(Finding(
                    rule="HTML/EmptyButtonAccessibleName",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=self.file_path,
                    line=btn["line"],
                    column=btn["col"],
                    component="<button>",
                    user_impact="Screen reader users hear 'unlabelled button' and cannot determine its purpose.",
                    why_it_matters="WCAG 2.1 Success Criterion 4.1.2 requires interactive controls to have an accessible name.",
                    reproduction_steps=f"Inspect <button> at {self.file_path}:{btn['line']}.",
                    description="<button> element has no visible text and no aria-label / title attribute.",
                    evidence=self.get_line_snippet(btn["line"]),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add descriptive button text or aria-label attribute.",
                    fix_example="<button type=\"button\" aria-label=\"Close modal\"><i class=\"icon-close\"></i></button>"
                ))
            self.current_button = None

        # Pop from tag stack
        if self.tag_stack:
            for i in range(len(self.tag_stack) - 1, -1, -1):
                if self.tag_stack[i][0] == tag_lower:
                    del self.tag_stack[i]
                    break

    def finalize(self):
        # Validate form inputs have labels
        for inp in self.form_inputs:
            elem_id = inp["id"]
            has_for_label = bool(elem_id and elem_id in self.labels_for)
            is_labeled = has_for_label or inp["aria_label"] or inp.get("inside_label", False)
            if not is_labeled:
                self.findings.append(Finding(
                    rule="HTML/MissingFormLabel",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=inp["line"],
                    end_line=inp["line"],
                    column=inp["col"],
                    end_column=inp["col"],
                    component=f"<{inp['tag']}>",
                    user_impact="Screen reader users do not receive field prompts when navigating into this form input.",
                    why_it_matters="WCAG 2.1 Success Criterion 3.3.2 and 1.3.1 require clear labels or instructions for user inputs.",
                    reproduction_steps=f"Focus the input field at {self.file_path}:{inp['line']}.",
                    description=f"Form control <{inp['tag']}> is not associated with a <label for=\"...\"> or aria-label.",
                    evidence=inp["snippet"][:400],
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add an explicit <label for='...'> matching the input id, or add an aria-label.",
                    fix_example=f"<label for=\"{elem_id or 'field-id'}\">Field Name</label>\n<{inp['tag']} id=\"{elem_id or 'field-id'}\">"
                ))

        # Check document-level requirements only if it's a standalone HTML document
        is_full_document = ("html" in self.seen_tags or "body" in self.seen_tags or "head" in self.seen_tags)
        if is_full_document:
            if not self.has_doctype:
                self.findings.append(Finding(
                    rule="HTML/MissingDoctype",
                    source="html_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component="<!DOCTYPE html>",
                    user_impact="Browsers may enter quirks mode, producing unpredictable rendering across rendering engines.",
                    why_it_matters="The HTML5 specification requires documents to start with <!DOCTYPE html> to ensure standard rendering mode.",
                    reproduction_steps=f"Inspect first line of {self.file_path}.",
                    description="HTML document is missing standard '<!DOCTYPE html>' declaration.",
                    evidence=self.get_line_snippet(1) or "(empty first line)",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Prepend '<!DOCTYPE html>' as the very first line of the document.",
                    fix_example="<!DOCTYPE html>\n<html lang=\"en\">"
                ))

            if not self.html_has_lang and "html" in self.seen_tags:
                self.findings.append(Finding(
                    rule="HTML/MissingLanguageAttribute",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component="<html lang=\"...\">",
                    user_impact="Text-to-speech tools may pronounce words using incorrect pronunciation rules and accent.",
                    why_it_matters="WCAG 2.1 Success Criterion 3.1.1 requires the default human language of each Web page to be programmatically determinable.",
                    reproduction_steps=f"Check the <html> tag in {self.file_path}.",
                    description="<html> root element is missing a valid 'lang' attribute.",
                    evidence=self.get_line_snippet(1),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add lang attribute to <html> tag (e.g. lang='en').",
                    fix_example="<html lang=\"en\">"
                ))

            if not self.has_viewport:
                self.findings.append(Finding(
                    rule="HTML/MissingViewportMeta",
                    source="html_analyzer",
                    category="visual_risk",
                    finding_type="potential_risk",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component="<meta name=\"viewport\">",
                    user_impact="Mobile devices render at fixed desktop resolution (typically 980px), forcing users to pinch-zoom.",
                    why_it_matters="Mobile browsers require a viewport meta tag to correctly scale layouts to the device screen width.",
                    reproduction_steps=f"Load {self.file_path} on a mobile device or responsive emulation.",
                    description="Missing responsive viewport meta tag '<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">'.",
                    evidence=self.get_line_snippet(1),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add the viewport meta tag inside the <head> element.",
                    fix_example="<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
                ))

            if not self.has_title and "head" in self.seen_tags:
                self.findings.append(Finding(
                    rule="HTML/MissingTitle",
                    source="html_analyzer",
                    category="accessibility",
                    finding_type="confirmed_defect",
                    severity=Severity.WARNING,
                    file_path=self.file_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    component="<title>",
                    user_impact="Browser tab title displays URL, confusing users navigating multiple tabs or using screen readers.",
                    why_it_matters="WCAG 2.1 Success Criterion 2.4.2 requires web pages to have descriptive titles.",
                    reproduction_steps=f"Check <head> element in {self.file_path}.",
                    description="Document <head> is missing a descriptive <title> tag.",
                    evidence=self.get_line_snippet(1),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Add a <title> element inside <head>.",
                    fix_example="<title>Page Title - Application Name</title>"
                ))


class HTMLAnalyzer:
    """Safe, deterministic static analyzer for HTML files."""

    def _sanitize_error_detail(self, e: Exception, file_path: Path, sandbox_root: Path) -> str:
        raw = str(e)
        try:
            raw = raw.replace(str(sandbox_root), ".").replace(str(file_path), file_path.name)
        except Exception:
            pass
        raw = re.sub(r"[A-Za-z]:\\[^:\"\'\n\r]+", "<path>", raw)
        raw = re.sub(r"/(?:Users|home|tmp|var|private)/[^:\"\'\n\r]+", "<path>", raw)
        return f"{type(e).__name__}: {raw[:200]}"

    def analyze_file(self, file_path: Path, sandbox_root: Path) -> List[Finding]:
        try:
            rel_path = file_path.relative_to(sandbox_root).as_posix()
        except ValueError:
            rel_path = file_path.name

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, sandbox_root)
            return [
                Finding(
                    rule="HTML/ReadError",
                    source="html_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Failed to read HTML file: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                )
            ]

        parser = SafeHTMLParser(raw_html=content, file_path=rel_path)
        try:
            parser.feed(content)
            parser.finalize()
        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, sandbox_root)
            parser.findings.append(Finding(
                rule="HTML/ParseError",
                source="html_analyzer",
                category="syntax",
                finding_type="confirmed_defect",
                severity=Severity.ERROR,
                file_path=rel_path,
                line=1,
                end_line=1,
                column=1,
                end_column=1,
                description=f"HTML parsing syntax failure: {err_msg}",
                evidence="",
                confidence=Confidence.MEDIUM,
                status=FindingStatus.OPEN
            ))

        parser.findings.sort(key=lambda f: (f.line, f.column or 0))
        return parser.findings
