"""Safe static CSS analyzer.

Strictly non-executing. Parses CSS rules, selectors, and declarations using
a safe deterministic tokenizer. Flags layout risks, overflow hazards,
accessibility violations (missing focus rings), conflicting declarations,
and stacking context collisions.

Supported syntax & limitations:
- Standard CSS syntax, @media queries, single-level '&' nesting, and unescaped colons.
- Unsupported: Preprocessor-specific constructs (Sass/SCSS mixins, @extend, variables,
  Less syntax), complex multi-level native CSS @nest hierarchies, dynamic CSS-in-JS,
  and runtime style injections. These limitations are documented rather than making
  unsupported accessibility or layout guarantees.
"""
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


class BlockState:
    """Represents a CSS block during hierarchical AST parsing."""
    def __init__(self, kind: str, header: str, full_sel: str, offset: int, media: Optional[str] = None):
        self.kind = kind
        self.header = header
        self.full_selector = full_sel
        self.offset = offset
        self.media_context = media
        # List of (prop, val, raw_decl, start_offset)
        self.declarations: List[Tuple[str, str, str, int]] = []


class CSSAnalyzer:
    """Safe static analyzer for CSS stylesheets."""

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
                    rule="CSS/ReadError",
                    source="css_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Failed to read CSS file: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                )
            ]

        try:
            return self._analyze_content(content, rel_path)
        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, sandbox_root)
            return [
                Finding(
                    rule="CSS/UnexpectedParseFailure",
                    source="css_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"CSS parse failure: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                )
            ]

    def _analyze_content(self, content: str, rel_path: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = content.splitlines()

        def get_line_snippet(ln: int) -> str:
            if 1 <= ln <= len(lines):
                return lines[ln - 1].strip()[:400]
            return ""

        # Mask comments, strings, and url(...) arguments preserving length and newlines
        clean_content = self.mask_css(content)

        def offset_to_loc(pos: int) -> Tuple[int, int]:
            line = content[:pos].count("\n") + 1
            last_nl = content.rfind("\n", 0, pos)
            col = (pos - last_nl) if last_nl != -1 else (pos + 1)
            return line, col

        def current_media(stack: List[BlockState]) -> Optional[str]:
            medias = [b.media_context for b in stack if b.media_context]
            return ' and '.join(medias) if medias else None

        def nearest_rule_selector(stack: List[BlockState]) -> str:
            for b in reversed(stack):
                if b.kind in ('rule', 'media_in_rule') and b.full_selector:
                    return b.full_selector
            return ''

        def resolve_nested_selector(parent_sel: str, child_sel: str) -> str:
            parent_parts = [p.strip() for p in parent_sel.split(',') if p.strip()]
            child_parts = [c.strip() for c in child_sel.split(',') if c.strip()]
            if not parent_parts:
                return child_sel
            combined = []
            for p in parent_parts:
                for c in child_parts:
                    if '&' in c:
                        combined.append(c.replace('&', p))
                    else:
                        combined.append(f"{p} {c}")
            return ', '.join(combined)

        n = len(clean_content)
        i = 0
        token_start = 0
        stack: List[BlockState] = []
        completed_rules: List[BlockState] = []

        while i < n:
            c = clean_content[i]

            if c == '{':
                raw_header_chunk = clean_content[token_start:i]
                trimmed_header = raw_header_chunk.strip()
                header_offset = token_start + raw_header_chunk.find(trimmed_header) if trimmed_header else token_start
                token_start = i + 1
                i += 1

                lower_header = trimmed_header.lower()
                if lower_header.startswith('@media'):
                    media_cond = trimmed_header[6:].strip()
                    parent_sel = nearest_rule_selector(stack)
                    if parent_sel:
                        b = BlockState('media_in_rule', trimmed_header, parent_sel, header_offset, media=media_cond)
                    else:
                        b = BlockState('media', trimmed_header, '', header_offset, media=media_cond)
                    stack.append(b)
                elif lower_header.startswith('@keyframes'):
                    b = BlockState('keyframes', trimmed_header, '', header_offset)
                    stack.append(b)
                elif lower_header.startswith('@font-face') or lower_header.startswith('@property') or lower_header.startswith('@supports') or lower_header.startswith('@layer'):
                    b = BlockState('ignore', trimmed_header, '', header_offset)
                    stack.append(b)
                else:
                    parent = stack[-1] if stack else None
                    if parent and parent.kind == 'keyframes':
                        b = BlockState('keyframe_stop', trimmed_header, trimmed_header, header_offset)
                        stack.append(b)
                    elif parent and parent.kind in ('rule', 'media_in_rule'):
                        parent_sel = nearest_rule_selector(stack)
                        full_sel = resolve_nested_selector(parent_sel, trimmed_header)
                        b = BlockState('rule', trimmed_header, full_sel, header_offset, media=current_media(stack))
                        stack.append(b)
                    else:
                        b = BlockState('rule', trimmed_header, trimmed_header, header_offset, media=current_media(stack))
                        stack.append(b)

            elif c == ';':
                decl_chunk = clean_content[token_start:i]
                trimmed_decl = decl_chunk.strip()
                if trimmed_decl and ':' in trimmed_decl and stack:
                    top = stack[-1]
                    if top.kind in ('rule', 'media_in_rule'):
                        prop, val = trimmed_decl.split(':', 1)
                        actual_offset = token_start + decl_chunk.find(trimmed_decl)
                        raw_decl = content[actual_offset : actual_offset + len(trimmed_decl)]
                        top.declarations.append((prop.strip().lower(), val.strip(), raw_decl, actual_offset))
                token_start = i + 1
                i += 1

            elif c == '}':
                decl_chunk = clean_content[token_start:i]
                trimmed_decl = decl_chunk.strip()
                if trimmed_decl and ':' in trimmed_decl and stack:
                    top = stack[-1]
                    if top.kind in ('rule', 'media_in_rule'):
                        prop, val = trimmed_decl.split(':', 1)
                        actual_offset = token_start + decl_chunk.find(trimmed_decl)
                        raw_decl = content[actual_offset : actual_offset + len(trimmed_decl)]
                        top.declarations.append((prop.strip().lower(), val.strip(), raw_decl, actual_offset))
                token_start = i + 1
                i += 1

                if stack:
                    finished = stack.pop()
                    if finished.kind in ('rule', 'media_in_rule') and finished.full_selector:
                        completed_rules.append(finished)
            else:
                i += 1

        # Handle unclosed blocks conservatively
        while stack:
            finished = stack.pop()
            if finished.kind in ('rule', 'media_in_rule') and finished.full_selector:
                completed_rules.append(finished)

        hover_selectors: Dict[str, int] = {}
        focus_selectors: Set[str] = set()

        def has_unescaped_pseudo(selector: str, pseudo: str) -> bool:
            pattern = re.compile(rf'(?<!\\)(?:\\\\)*{re.escape(pseudo)}\b')
            return bool(pattern.search(selector))

        for rule in completed_rules:
            selector_raw = rule.full_selector
            if not selector_raw:
                continue

            selectors = [s.strip() for s in selector_raw.split(",") if s.strip()]
            rule_line_num, _ = offset_to_loc(rule.offset)

            # Track hover vs focus without false positives from escaped colons (e.g. .btn\:hover)
            for sel in selectors:
                if has_unescaped_pseudo(sel, ":hover"):
                    base_sel = re.sub(r"(?<!\\)(?:\\\\)*:hover\b", "", sel).strip()
                    hover_selectors[base_sel] = rule_line_num
                if (has_unescaped_pseudo(sel, ":focus") or 
                    has_unescaped_pseudo(sel, ":focus-visible") or 
                    has_unescaped_pseudo(sel, ":focus-within")):
                    base_sel = re.sub(r"(?<!\\)(?:\\\\)*(?::focus-visible|:focus-within|:focus)\b", "", sel).strip()
                    focus_selectors.add(base_sel)

            # Analyze declarations in block
            seen_props: Dict[str, str] = {}

            # Check if block provides alternative focus indicator or responsive max-width constraint
            # Focus alternative is valid ONLY if the rule targets a focus state on the element
            # receiving focus AND provides a visibly effective (non-transparent) box-shadow.
            is_focus_state_rule = self._is_terminal_focus_selector(selector_raw)
            has_focus_alternative = is_focus_state_rule and any(
                p == "box-shadow" and self._is_visible_box_shadow(v)
                for p, v, _, _ in rule.declarations
            )
            has_fluid_max_width = False
            for p, v, _, _ in rule.declarations:
                if p == "max-width":
                    if v in ("100%", "100vw"):
                        has_fluid_max_width = True
                        break
                    mw_m = re.search(r"^(\d+)px$", v)
                    if mw_m and int(mw_m.group(1)) <= 600:
                        has_fluid_max_width = True
                        break

            for prop, val, raw_decl, decl_start_offset in rule.declarations:
                decl_line, decl_col = offset_to_loc(decl_start_offset)
                decl_end_offset = max(decl_start_offset, decl_start_offset + len(raw_decl) - 1)
                decl_end_line, decl_end_col = offset_to_loc(decl_end_offset)
                if decl_end_line == decl_line and decl_end_col < decl_col:
                    decl_end_col = decl_col

                # Check 1: Outline none / 0 without focus indicator
                if prop == "outline" and val in ("none", "0"):
                    if not has_focus_alternative and not self._is_focus_visible_reset_selector(selector_raw):
                        findings.append(Finding(
                            rule="CSS/OutlineRemovedWithoutReplacement",
                            source="css_analyzer",
                            category="accessibility",
                            finding_type="confirmed_defect",
                            severity=Severity.WARNING,
                            file_path=rel_path,
                            line=decl_line,
                            end_line=decl_end_line,
                            column=decl_col,
                            end_column=decl_end_col,
                            component=selector_raw[:40],
                            user_impact="Keyboard users cannot see which interactive element currently has focus.",
                            why_it_matters="WCAG 2.1 Success Criterion 2.4.7 (Focus Visible) requires keyboard focus indicators to be clearly visible.",
                            reproduction_steps=f"Inspect rule '{selector_raw}' at {rel_path}:{decl_line}:{decl_col} and Tab through elements.",
                            description=f"Rule '{selector_raw}' removes focus outline with 'outline: {val}' without providing an alternative focus ring.",
                            evidence=get_line_snippet(decl_line),
                            confidence=Confidence.HIGH,
                            status=FindingStatus.OPEN,
                            suggested_fix="Replace 'outline: none' with a custom visible outline or box-shadow on :focus-visible.",
                            fix_example=f"{selector_raw}:focus-visible {{\n  outline: 2px solid #38bdf8;\n  outline-offset: 2px;\n}}"
                        ))

                # Check 2: Fixed pixel width exceeding mobile viewport
                if prop == "width":
                    px_match = re.search(r"^(\d+)px$", val)
                    if px_match and not has_fluid_max_width:
                        px_val = int(px_match.group(1))
                        if px_val > 600:
                            should_flag = True
                            risk_confidence = Confidence.MEDIUM
                            explanation = f"Fixed width of {px_val}px declared on '{selector_raw[:35]}'. Potential mobile overflow hazard."

                            if rule.media_context:
                                min_width_val, max_width_val = self.parse_media_width_constraints(rule.media_context)

                                if min_width_val is not None:
                                    if min_width_val >= px_val:
                                        should_flag = False
                                    else:
                                        should_flag = True
                                        explanation = (
                                            f"Fixed width of {px_val}px declared in '@media ({rule.media_context})' "
                                            f"exceeds the breakpoint min-width ({min_width_val}px). "
                                            f"Potential layout overflow on viewports between {min_width_val}px and {px_val}px."
                                        )
                                elif max_width_val is not None:
                                    should_flag = True
                                    risk_confidence = Confidence.HIGH
                                    explanation = (
                                        f"Fixed width of {px_val}px declared in narrow viewport '@media ({rule.media_context})'. "
                                        f"High overflow hazard on mobile screens."
                                    )
                                else:
                                    should_flag = True
                                    risk_confidence = Confidence.LOW
                                    explanation = (
                                        f"Fixed width of {px_val}px declared in '@media ({rule.media_context})'. "
                                        f"Lexical analyzer cannot verify breakpoint constraints; potential layout overflow."
                                    )

                            if should_flag:
                                findings.append(Finding(
                                    rule="CSS/FixedWidthOverflowRisk",
                                    source="css_analyzer",
                                    category="visual_risk",
                                    finding_type="potential_risk",
                                    severity=Severity.WARNING,
                                    file_path=rel_path,
                                    line=decl_line,
                                    end_line=decl_end_line,
                                    column=decl_col,
                                    end_column=decl_end_col,
                                    component=selector_raw[:40],
                                    user_impact="Layout will cause horizontal scrolling or clipping on smaller screens and mobile devices.",
                                    why_it_matters="Fixed widths above 600px break responsive fluidity unless constrained with max-width: 100% or protected by wide-screen min-width breakpoints.",
                                    reproduction_steps=f"Inspect rule '{selector_raw}' on viewports narrower than {px_val}px.",
                                    description=explanation,
                                    evidence=get_line_snippet(decl_line),
                                    confidence=risk_confidence,
                                    status=FindingStatus.OPEN,
                                    suggested_fix=f"Use 'max-width: {px_val}px; width: 100%;' to ensure responsive scaling.",
                                    fix_example=f"max-width: {px_val}px;\nwidth: 100%;"
                                ))
                    elif val == "100vw":
                        findings.append(Finding(
                            rule="CSS/ViewportWidthScrollbarHazard",
                            source="css_analyzer",
                            category="visual_risk",
                            finding_type="potential_risk",
                            severity=Severity.INFO,
                            file_path=rel_path,
                            line=decl_line,
                            end_line=decl_end_line,
                            column=decl_col,
                            end_column=decl_end_col,
                            component=selector_raw[:40],
                            user_impact="Causes unexpected horizontal scrollbar on Windows/desktop browsers when vertical scrollbar appears.",
                            why_it_matters="100vw includes the width of the vertical scrollbar, causing body width to exceed visible viewport.",
                            reproduction_steps=f"Load page with content taller than window and inspect horizontal scrollbar.",
                            description="Declaration 'width: 100vw' can trigger unintended horizontal scrollbar.",
                            evidence=get_line_snippet(decl_line),
                            confidence=Confidence.HIGH,
                            status=FindingStatus.OPEN,
                            suggested_fix="Use 'width: 100%' instead of '100vw'.",
                            fix_example="width: 100%;"
                        ))

                # Check 3: Negative margins creating overlap risks
                if prop in ("margin-top", "margin-left", "margin-bottom", "margin-right", "margin"):
                    if re.search(r"-\d{2,}px", val):
                        findings.append(Finding(
                            rule="CSS/NegativeMarginOverlapRisk",
                            source="css_analyzer",
                            category="visual_risk",
                            finding_type="potential_risk",
                            severity=Severity.INFO,
                            file_path=rel_path,
                            line=decl_line,
                            end_line=decl_end_line,
                            column=decl_col,
                            end_column=decl_end_col,
                            component=selector_raw[:40],
                            user_impact="Large negative margins may cause text or interactive buttons to overlap and become unclickable.",
                            why_it_matters="Negative margins pull elements outside their layout flow, risking unintended collision on responsive viewports.",
                            reproduction_steps=f"Inspect layout flow of '{selector_raw}' at {rel_path}:{decl_line}:{decl_col}.",
                            description=f"Significant negative margin '{val}' on '{selector_raw[:35]}'. Potential element collision risk.",
                            evidence=get_line_snippet(decl_line),
                            confidence=Confidence.LOW,
                            status=FindingStatus.OPEN,
                            suggested_fix="Consider using flexbox, grid, or transform: translateY() for offset positioning.",
                            fix_example="transform: translateY(-20px);"
                        ))

                # Check 4: Unusually high z-index (stacking conflict)
                if prop == "z-index":
                    z_match = re.search(r"^(\d+)$", val)
                    if z_match and int(z_match.group(1)) > 9999:
                        findings.append(Finding(
                            rule="CSS/ExcessiveZIndex",
                            source="css_analyzer",
                            category="code_quality",
                            finding_type="potential_risk",
                            severity=Severity.INFO,
                            file_path=rel_path,
                            line=decl_line,
                            end_line=decl_end_line,
                            column=decl_col,
                            end_column=decl_end_col,
                            component=selector_raw[:40],
                            user_impact="Dropdowns, tooltips, or modals from libraries may be hidden beneath or conflict with this layer.",
                            why_it_matters="Arbitrary high z-index values (e.g. 999999) trigger 'z-index wars' and indicate unmanaged stacking contexts.",
                            reproduction_steps=f"Check z-index layering against modals/tooltips.",
                            description=f"Extremely high z-index ({val}) declared on '{selector_raw[:35]}'.",
                            evidence=get_line_snippet(decl_line),
                            confidence=Confidence.HIGH,
                            status=FindingStatus.OPEN,
                            suggested_fix="Use structured CSS variables for z-index layers (e.g. --z-dropdown: 100, --z-modal: 500).",
                            fix_example="z-index: var(--z-modal, 100);"
                        ))

                # Check 5: Duplicate property in same rule block
                # Compare against unmasked raw_decl so different URLs/strings are not conflated
                raw_val = raw_decl.split(':', 1)[1].strip() if ':' in raw_decl else val
                if prop in seen_props and seen_props[prop] == raw_val:
                    findings.append(Finding(
                        rule="CSS/DuplicateDeclaration",
                        source="css_analyzer",
                        category="code_quality",
                        finding_type="confirmed_defect",
                        severity=Severity.INFO,
                        file_path=rel_path,
                        line=decl_line,
                        end_line=decl_end_line,
                        column=decl_col,
                        end_column=decl_end_col,
                        component=selector_raw[:40],
                        user_impact="Redundant CSS payload increases stylesheet size slightly.",
                        why_it_matters="Duplicate identical declarations in a single block are redundant dead code.",
                        reproduction_steps=f"Inspect block '{selector_raw}' at line {decl_line}.",
                        description=f"Duplicate identical declaration '{prop}: {raw_val}' in rule '{selector_raw[:35]}'.",
                        evidence=get_line_snippet(decl_line),
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix=f"Remove redundant second '{prop}' declaration.",
                        fix_example=f"{prop}: {raw_val};"
                    ))
                seen_props[prop] = raw_val

        # Check 6: :hover styled without :focus
        for base_sel, h_line in hover_selectors.items():
            if base_sel not in focus_selectors and not any(f in base_sel for f in ("input", "textarea")):
                h_snippet = get_line_snippet(h_line)
                findings.append(Finding(
                    rule="CSS/HoverWithoutFocus",
                    source="css_analyzer",
                    category="accessibility",
                    finding_type="potential_risk",
                    severity=Severity.WARNING,
                    file_path=rel_path,
                    line=h_line,
                    end_line=h_line,
                    column=1,
                    end_column=1,
                    component=f"{base_sel}:hover",
                    user_impact="Visual interactive feedback is provided to mouse users but withheld from keyboard navigation users.",
                    why_it_matters="WCAG 2.1 requires interactive state cues available on hover to also be provided on keyboard focus.",
                    reproduction_steps=f"Navigate to {base_sel} using keyboard Tab; compare appearance with mouse hover.",
                    description=f"Selector '{base_sel}:hover' has hover styles but lacks a matching ':focus' or ':focus-visible' rule.",
                    evidence=h_snippet,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.OPEN,
                    suggested_fix=f"Pair hover style with focus: '{base_sel}:hover, {base_sel}:focus-visible'.",
                    fix_example=f"{base_sel}:hover,\n{base_sel}:focus-visible {{\n  /* shared interactive styles */\n}}"
                ))

        findings.sort(key=lambda f: (f.line, f.column or 0))
        return findings

    @staticmethod
    def _split_selector_branches(selector_raw: str) -> List[str]:
        branches: List[str] = []
        curr: List[str] = []
        p_depth = 0
        b_depth = 0
        for ch in selector_raw:
            if ch == "(" and b_depth == 0:
                p_depth += 1
                curr.append(ch)
            elif ch == ")" and b_depth == 0:
                p_depth = max(0, p_depth - 1)
                curr.append(ch)
            elif ch == "[" and p_depth == 0:
                b_depth += 1
                curr.append(ch)
            elif ch == "]" and p_depth == 0:
                b_depth = max(0, b_depth - 1)
                curr.append(ch)
            elif ch == "," and p_depth == 0 and b_depth == 0:
                b = "".join(curr).strip()
                if b:
                    branches.append(b)
                curr = []
            else:
                curr.append(ch)
        if curr:
            b = "".join(curr).strip()
            if b:
                branches.append(b)
        return branches

    @staticmethod
    def _is_terminal_focus_selector(selector_raw: str) -> bool:
        """
        Determines whether EVERY comma-separated branch in selector_raw strictly targets
        a terminal focus state (:focus, :focus-visible, or :focus-within) on the element
        receiving focus, rather than an ancestor or an unfocused base selector.
        """
        if not selector_raw:
            return False
        branches = CSSAnalyzer._split_selector_branches(selector_raw)
        if not branches:
            return False

        for branch in branches:
            masked = list(branch)
            p_depth = 0
            b_depth = 0
            for idx, ch in enumerate(branch):
                if ch == "(" and b_depth == 0:
                    p_depth += 1
                    masked[idx] = "?"
                elif ch == ")" and b_depth == 0:
                    p_depth = max(0, p_depth - 1)
                    masked[idx] = "?"
                elif ch == "[" and p_depth == 0:
                    b_depth += 1
                    masked[idx] = "?"
                elif ch == "]" and p_depth == 0:
                    b_depth = max(0, b_depth - 1)
                    masked[idx] = "?"
                elif p_depth > 0 or b_depth > 0:
                    masked[idx] = "?"
            masked_str = "".join(masked)

            # Find combinators outside parens/brackets
            comb_matches = list(re.finditer(r"[\s>+~]", masked_str))
            if comb_matches:
                last_comb_end = comb_matches[-1].end()
                terminal_masked = masked_str[last_comb_end:].strip()
                terminal_raw = branch[last_comb_end:].strip()
            else:
                terminal_masked = masked_str.strip()
                terminal_raw = branch.strip()

            focus_pat = re.compile(r"(?<!\\)::?(?:focus|focus-visible|focus-within)\b")
            if not focus_pat.search(terminal_masked):
                if not CSSAnalyzer._is_terminal_focus_in_is_or_where(terminal_raw):
                    return False

        return True

    @staticmethod
    def _is_terminal_focus_in_is_or_where(terminal_raw: str) -> bool:
        """
        Inspects :is(...) and :where(...) pseudo-classes on the terminal compound selector.
        Returns True if any argument branch represents a terminal focus state on this element.
        Excludes :not(...), ancestor combinators, and non-focus selectors.
        """
        focus_pat = re.compile(r"(?<!\\)::?(?:focus|focus-visible|focus-within)\b")
        for m in re.finditer(r":(?:is|where)\(", terminal_raw):
            start = m.end()
            depth = 1
            i = start
            while i < len(terminal_raw) and depth > 0:
                if terminal_raw[i] == "(":
                    depth += 1
                elif terminal_raw[i] == ")":
                    depth -= 1
                i += 1
            if depth == 0:
                inner = terminal_raw[start:i-1]
                args: List[str] = []
                curr: List[str] = []
                p_depth = 0
                for ch in inner:
                    if ch == "(":
                        p_depth += 1
                        curr.append(ch)
                    elif ch == ")":
                        p_depth = max(0, p_depth - 1)
                        curr.append(ch)
                    elif ch == "," and p_depth == 0:
                        args.append("".join(curr).strip())
                        curr = []
                    else:
                        curr.append(ch)
                if curr:
                    args.append("".join(curr).strip())

                for arg in args:
                    # Mask parentheses in arg so nested :not(...) or other pseudo-args are masked
                    arg_masked = list(arg)
                    ad = 0
                    for idx, c in enumerate(arg):
                        if c == "(":
                            ad += 1
                            arg_masked[idx] = "?"
                        elif c == ")":
                            ad = max(0, ad - 1)
                            arg_masked[idx] = "?"
                        elif ad > 0:
                            arg_masked[idx] = "?"
                    arg_masked_str = "".join(arg_masked)
                    comb_m = list(re.finditer(r"[\s>+~]", arg_masked_str))
                    if comb_m:
                        arg_term_masked = arg_masked_str[comb_m[-1].end():].strip()
                    else:
                        arg_term_masked = arg_masked_str.strip()

                    if focus_pat.search(arg_term_masked):
                        return True
        return False

    @staticmethod
    def _is_visible_box_shadow(val: str) -> bool:
        """
        Evaluates whether a box-shadow value provides a visible (non-transparent) focus alternative.
        Returns False for 'none', '0', fully transparent shadows, or zero-dimension shadows.
        """
        v = val.strip().lower()
        if v in ("none", "0", "initial", "inherit", "unset"):
            return False

        # Split multiple comma-separated shadows outside parentheses
        shadows: List[str] = []
        curr: List[str] = []
        p_depth = 0
        for ch in v:
            if ch == "(":
                p_depth += 1
                curr.append(ch)
            elif ch == ")":
                p_depth = max(0, p_depth - 1)
                curr.append(ch)
            elif ch == "," and p_depth == 0:
                shadows.append("".join(curr).strip())
                curr = []
            else:
                curr.append(ch)
        if curr:
            shadows.append("".join(curr).strip())

        for s in shadows:
            if CSSAnalyzer._is_single_shadow_visible(s):
                return True
        return False

    @staticmethod
    def _is_single_shadow_visible(s: str) -> bool:
        if not s or s.strip().lower() in ("none", "0"):
            return False
        v = s.strip().lower()
        # If explicitly keyword transparent without another visible color
        if "transparent" in v and not re.search(
            r"#[0-9a-f]{3,8}|rgba?\(|hsla?\(|\b(?:blue|red|black|white|gray|green|yellow|orange|purple|cyan)\b",
            v.replace("transparent", "")
        ):
            return False
        # Fully transparent alpha in rgba, hsla, or modern slash syntax
        alpha_0_patterns = [
            r"rgba?\s*\([^)]*,\s*0(?:\.0+)?\s*\)",
            r"hsla?\s*\([^)]*,\s*0(?:\.0+)?\s*\)",
            r"rgba?\s*\([^)]*/\s*0(?:\.0+)?%?\s*\)",
            r"hsla?\s*\([^)]*/\s*0(?:\.0+)?%?\s*\)",
            r"#00000000|#[0-9a-f]{6}00|#[0-9a-f]{3}0\b"
        ]
        for pat in alpha_0_patterns:
            if re.search(pat, v):
                return False

        # Strip color definitions (hex, rgb/rgba, hsl/hsla, named colors) and keyword 'inset'
        no_color = re.sub(r"#[0-9a-fA-F]{3,8}\b", " ", v)
        no_color = re.sub(r"(?:rgba?|hsla?|hwb|lab|lch|color)\s*\([^)]*\)", " ", no_color)
        no_color = re.sub(r"\b(?:inset|transparent|currentcolor|[a-zA-Z]+)\b", " ", no_color)

        dims = re.findall(r"[-+]?\d*\.?\d+(?:px|em|rem|%|vh|vw)?", no_color)
        if dims:
            nums = [float(re.sub(r"[a-z%]", "", d)) for d in dims if re.sub(r"[a-z%]", "", d)]
            if nums and all(n == 0.0 for n in nums):
                return False
        else:
            return False
        return True

    @staticmethod
    def _is_focus_visible_reset_selector(selector_raw: str) -> bool:
        """
        Determines whether a rule's selector strictly represents a valid focus-visible reset
        on the terminal focusable element across all selector branches.
        """
        if not selector_raw:
            return False
        branches = CSSAnalyzer._split_selector_branches(selector_raw)
        if not branches:
            return False

        terminal_reset_pattern = re.compile(
            r"(?<!\\)(?:::?focus)?::?not\(\s*:focus-visible\s*\)(?:\s*:[a-zA-Z0-9_\-]+|\s*\.[a-zA-Z0-9_\-]+|\s*\[[^\]]*\])*\s*$"
        )
        for branch in branches:
            if not terminal_reset_pattern.search(branch):
                return False
        return True

    @staticmethod
    def mask_css(text: str) -> str:
        """
        Mask comments, strings, and url(...) arguments with spaces while preserving
        exact line numbers and character offsets.
        """
        chars = list(text)
        n = len(text)
        i = 0
        while i < n:
            # 1. Block comment: /* ... */
            if i + 1 < n and text[i:i+2] == '/*':
                start = i
                i += 2
                while i + 1 < n and text[i:i+2] != '*/':
                    i += 1
                if i + 1 < n:
                    i += 2
                for k in range(start, min(i, n)):
                    if chars[k] != '\n':
                        chars[k] = ' '
            # 2. String literal: "..." or '...'
            elif text[i] in ('"', "'"):
                quote = text[i]
                start = i
                i += 1
                while i < n and text[i] != quote:
                    if text[i] == '\\' and i + 1 < n:
                        i += 2
                    elif text[i] == '\n':
                        break  # unclosed string before newline
                    else:
                        i += 1
                if i < n and text[i] == quote:
                    i += 1
                for k in range(start, min(i, n)):
                    if chars[k] != '\n':
                        chars[k] = ' '
            # 3. url(...) arguments (handles unquoted data URIs, queries with semicolons, and braces)
            elif i + 4 <= n and text[i:i+4].lower() == 'url(':
                start_arg = i + 4
                i = start_arg
                paren_depth = 1
                while i < n and paren_depth > 0:
                    if text[i] == '\\' and i + 1 < n:
                        i += 2
                    elif text[i] in ('"', "'"):
                        q = text[i]
                        i += 1
                        while i < n and text[i] != q:
                            if text[i] == '\\' and i + 1 < n:
                                i += 2
                            elif text[i] == '\n':
                                break
                            else:
                                i += 1
                        if i < n and text[i] == q:
                            i += 1
                    elif text[i] == '(':
                        paren_depth += 1
                        i += 1
                    elif text[i] == ')':
                        paren_depth -= 1
                        if paren_depth == 0:
                            break
                        i += 1
                    else:
                        i += 1
                end_arg = i
                for k in range(start_arg, min(end_arg, n)):
                    if chars[k] != '\n':
                        chars[k] = ' '
                if i < n and text[i] == ')':
                    i += 1
            else:
                i += 1
        return ''.join(chars)

    @staticmethod
    def parse_media_width_constraints(media_ctx: str) -> Tuple[Optional[int], Optional[int]]:
        min_w: Optional[int] = None
        max_w: Optional[int] = None

        def to_px(val_str: str, unit: str) -> int:
            v = float(val_str)
            if unit.lower() in ("rem", "em"):
                return int(v * 16)
            return int(v)

        # 1. Level 4 range: e.g. 768px <= width <= 1200px
        m_range = re.search(
            r'([\d\.]+)\s*(px|rem|em)\s*(?:<=|<)\s*width\s*(?:<=|<)\s*([\d\.]+)\s*(px|rem|em)',
            media_ctx,
            re.IGNORECASE
        )
        if m_range:
            min_w = to_px(m_range.group(1), m_range.group(2))
            max_w = to_px(m_range.group(3), m_range.group(4))
            return min_w, max_w

        # Reverse range: e.g. 1200px >= width >= 768px
        m_range_rev = re.search(
            r'([\d\.]+)\s*(px|rem|em)\s*(?:>=|>)\s*width\s*(?:>=|>)\s*([\d\.]+)\s*(px|rem|em)',
            media_ctx,
            re.IGNORECASE
        )
        if m_range_rev:
            max_w = to_px(m_range_rev.group(1), m_range_rev.group(2))
            min_w = to_px(m_range_rev.group(3), m_range_rev.group(4))
            return min_w, max_w

        # 2. Level 4 single comparisons
        m = re.search(r'width\s*(?:>=|>)\s*([\d\.]+)\s*(px|rem|em)', media_ctx, re.IGNORECASE)
        if m:
            min_w = to_px(m.group(1), m.group(2))

        m = re.search(r'width\s*(?:<=|<)\s*([\d\.]+)\s*(px|rem|em)', media_ctx, re.IGNORECASE)
        if m:
            max_w = to_px(m.group(1), m.group(2))

        m = re.search(r'([\d\.]+)\s*(px|rem|em)\s*(?:<=|<)\s*width', media_ctx, re.IGNORECASE)
        if m:
            min_w = to_px(m.group(1), m.group(2))

        m = re.search(r'([\d\.]+)\s*(px|rem|em)\s*(?:>=|>)\s*width', media_ctx, re.IGNORECASE)
        if m:
            max_w = to_px(m.group(1), m.group(2))

        # 3. Level 3 legacy syntax
        m = re.search(r'min-width\s*:\s*([\d\.]+)\s*(px|rem|em)', media_ctx, re.IGNORECASE)
        if m:
            min_w = to_px(m.group(1), m.group(2))

        m = re.search(r'max-width\s*:\s*([\d\.]+)\s*(px|rem|em)', media_ctx, re.IGNORECASE)
        if m:
            max_w = to_px(m.group(1), m.group(2))

        return min_w, max_w
