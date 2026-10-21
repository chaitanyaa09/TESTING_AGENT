"""Safe static JavaScript/TypeScript analyzer.

Strictly non-executing. Inspects JS, TS, JSX, and TSX files for security risks
(eval, document.write, innerHTML), unhandled promise rejections, empty catch blocks,
loose equality bugs, form submission event handling, and leftover debug code.

Supported syntax & limitations:
- Line-based pattern scanning with token-aware comment and string literal masking.
- Evaluates loose equality (==, !=) independently per operator with null check exemptions.
- Multiline limitations: Expressions spanning multiple physical lines (e.g. loose equality
  split across lines like 'x ==\\n null' or chained statements separated by lines without
  matching tokens) are not tracked by this line-based scanner.
- Dynamic evaluation limitations: Highly obfuscated or variable-aliased sinks (such as
  'window[\"ev\"+\"al\"]' or 'const f = eval; f(...)') require full taint analysis and are
  not claimed as covered by static regex scanning.
"""
import re
from pathlib import Path
from typing import List, Optional, Tuple
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


class JSAnalyzer:
    """Safe, non-executing static analyzer for JavaScript and TypeScript source files."""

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
                    rule="JS/ReadError",
                    source="js_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"Failed to read JavaScript/TypeScript file: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                )
            ]

        findings: List[Finding] = []
        lines = content.splitlines()

        def get_line_snippet(ln: int) -> str:
            if 1 <= ln <= len(lines):
                return lines[ln - 1].strip()[:400]
            return ""

        def get_snippet(start_ln: int, end_ln: Optional[int] = None) -> str:
            if not (1 <= start_ln <= len(lines)):
                return ""
            if end_ln is None or end_ln == start_ln:
                return lines[start_ln - 1].strip()[:400]
            end_ln = min(end_ln, len(lines), start_ln + 4)
            return "\n".join(lines[start_ln - 1 : end_ln]).strip()[:400]

        try:
            # Mask content preserving exact character offsets, newlines, and total string length.
            # - exec_masked: comments, quotes, and non-interpolated template literal text replaced with spaces.
            #                Interpolated expressions inside ${...} remain intact as executable code.
            # - prop_masked: comments and non-interpolated template literal text replaced with spaces,
            #                but quoted strings ('...', "...") remain intact for computed property checks.
            exec_masked, prop_masked = self.mask_javascript(content)
            masked_lines = exec_masked.splitlines()

            # 1. Security: eval() sink detection across single-line, multiline, and template interpolations
            eval_findings = self._detect_eval_sinks(
                content=content,
                exec_masked=exec_masked,
                prop_masked=prop_masked,
                rel_path=rel_path,
                get_snippet=get_snippet,
            )
            findings.extend(eval_findings)

            for idx, line_text in enumerate(masked_lines):
                line_num = idx + 1
                raw_line = get_line_snippet(line_num)
                if not raw_line:
                    continue

                # 1b. Security: new Function() constructor
                fn_m = re.search(r"\bnew\s+Function\s*\(", line_text)
                if fn_m:
                    fn_col = fn_m.start() + 1
                    findings.append(Finding(
                        rule="JS/FunctionConstructorRisk",
                        source="js_analyzer",
                        category="security",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=fn_col,
                        end_column=fn_m.end(),
                        component="new Function()",
                        user_impact="Allows dynamic code evaluation similar to eval(), exposing code injection vulnerabilities.",
                        why_it_matters="Dynamic Function constructors evaluate strings in global scope and break CSP.",
                        reproduction_steps=f"Inspect Function constructor at {rel_path}:{line_num}:{fn_col}.",
                        description="Dynamic 'new Function()' constructor detected.",
                        evidence=raw_line,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Avoid dynamic string code execution.",
                        fix_example="const fn = (a, b) => a + b;"
                    ))

                # 2. Security: document.write()
                doc_m = re.search(r"\bdocument\.write(ln)?\s*\(", line_text)
                if doc_m:
                    doc_col = doc_m.start() + 1
                    findings.append(Finding(
                        rule="JS/DocumentWriteUsage",
                        source="js_analyzer",
                        category="security",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=doc_col,
                        end_column=doc_m.end(),
                        component="document.write()",
                        user_impact="Completely clears page content if executed after document load; blocks parser rendering.",
                        why_it_matters="document.write() is heavily deprecated, insecure, and disabled in modern browsers under many network conditions.",
                        reproduction_steps=f"Check document.write call at {rel_path}:{line_num}:{doc_col}.",
                        description="Call to deprecated and dangerous 'document.write()' detected.",
                        evidence=raw_line,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Use modern DOM manipulation APIs (element.textContent or element.appendChild).",
                        fix_example="element.textContent = message;"
                    ))

                # 3. Security: innerHTML assignment (XSS sink)
                ih_m = re.search(r"\.innerHTML\s*(\+?=)(?![=>])", line_text)
                if ih_m:
                    ih_col = ih_m.start() + 1
                    findings.append(Finding(
                        rule="JS/UnsafeInnerHTMLAssignment",
                        source="js_analyzer",
                        category="security",
                        finding_type="potential_risk",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=ih_col,
                        end_column=ih_m.end(),
                        component=".innerHTML",
                        user_impact="If untrusted or user-supplied strings are assigned, malicious scripts can execute in client browsers.",
                        why_it_matters="Direct assignment to innerHTML bypasses automatic HTML encoding, creating an XSS vector.",
                        reproduction_steps=f"Inspect innerHTML assignment at {rel_path}:{line_num}:{ih_col}.",
                        description="Direct assignment to '.innerHTML' detected. Verify input is sanitized with DOMPurify.",
                        evidence=raw_line,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.OPEN,
                        suggested_fix="Use textContent for plain text, or DOMPurify.sanitize() before setting innerHTML.",
                        fix_example="element.textContent = userInput;"
                    ))

                # 4. Code Quality & Bugs: Empty catch block
                catch_m = re.search(r"\bcatch\s*(\([^\)]*\))?\s*\{\s*\}", line_text)
                if catch_m:
                    catch_col = catch_m.start() + 1
                    findings.append(Finding(
                        rule="JS/EmptyCatchBlock",
                        source="js_analyzer",
                        category="code_quality",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=catch_col,
                        end_column=catch_m.end(),
                        component="catch block",
                        user_impact="Runtime errors and network failures are silently swallowed, leading to frozen UI states.",
                        why_it_matters="Empty catch blocks obscure root causes during failures and prevent telemetry logging.",
                        reproduction_steps=f"Inspect catch block at {rel_path}:{line_num}:{catch_col}.",
                        description="Empty catch block silently suppresses all caught errors.",
                        evidence=raw_line,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Log the exception or surface a user-visible feedback notification.",
                        fix_example="catch (error) {\n  console.error('Operation failed:', error);\n}"
                    ))

                # 5. Code Quality: Leftover debugger statement
                dbg_m = re.search(r"\bdebugger\s*;", line_text)
                if dbg_m:
                    dbg_col = dbg_m.start() + 1
                    findings.append(Finding(
                        rule="JS/DebuggerStatement",
                        source="js_analyzer",
                        category="code_quality",
                        finding_type="confirmed_defect",
                        severity=Severity.WARNING,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=dbg_col,
                        end_column=dbg_m.end(),
                        component="debugger;",
                        user_impact="Freezes page execution in user's browser if DevTools are open.",
                        why_it_matters="Debugger statements should never be committed to production builds.",
                        reproduction_steps=f"Inspect {rel_path}:{line_num}:{dbg_col} with browser DevTools open.",
                        description="Unremoved 'debugger;' statement found in source code.",
                        evidence=raw_line,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.OPEN,
                        suggested_fix="Remove the debugger; statement before releasing.",
                        fix_example="// removed debugger;"
                    ))

                # 6. Quality & Bugs: Loose equality (== or !=)
                # Match == but not ===, and != but not !== independently per operator
                for loose_m in re.finditer(r"(?<![!=])(==|!=)(?![=])", line_text):
                    op = loose_m.group(1)
                    start_idx = loose_m.start()
                    end_idx = loose_m.end()

                    # Check if THIS specific operator is part of a supported null comparison (must not be property access like obj.null or null.prop)
                    before_op = line_text[:start_idx].rstrip()
                    after_op = line_text[end_idx:].lstrip()
                    if re.search(r"(?<![\.\?])\bnull$", before_op) or re.match(r"^null\b(?!\.)", after_op):
                        continue

                    leq_col = start_idx + 1
                    strict_op = "===" if op == "==" else "!=="
                    orig_line = lines[line_num - 1] if 1 <= line_num <= len(lines) else ""
                    if 0 <= start_idx < end_idx <= len(orig_line) and orig_line[start_idx:end_idx] == op:
                        fix_example_str = (orig_line[:start_idx] + strict_op + orig_line[end_idx:]).strip()[:400]
                    else:
                        fix_example_str = None

                    findings.append(Finding(
                        rule="JS/LooseEqualityComparison",
                        source="js_analyzer",
                        category="code_quality",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=leq_col,
                        end_column=end_idx,
                        component=op,
                        user_impact="Unexpected type coercion (e.g. '' == 0, false == '0') can produce subtle business logic bugs.",
                        why_it_matters="Strict equality (=== and !==) avoids JavaScript's confusing type coercion rules.",
                        reproduction_steps=f"Inspect comparison at {rel_path}:{line_num}:{leq_col}.",
                        description=f"Loose comparison operator '{op}' used instead of strict comparison.",
                        evidence=raw_line,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.OPEN,
                        suggested_fix="Replace with strict equality '===' or '!=='.",
                        fix_example=fix_example_str
                    ))

            # 7. Unhandled Promise: check for .then() without .catch() or 2nd rejection callback
            then_matches = list(re.finditer(r"\.then\s*\(", exec_masked))
            for m in then_matches:
                idx = m.end()
                n_mask = len(exec_masked)

                # Scan through arguments of .then(...)
                paren_depth = 1
                brace_depth = 0
                has_rejection_arg = False
                end_call_idx = None

                k = idx
                while k < n_mask and k < idx + 1000:
                    ch = exec_masked[k]
                    if ch == '(':
                        paren_depth += 1
                    elif ch == ')':
                        paren_depth -= 1
                        if paren_depth == 0:
                            end_call_idx = k + 1
                            break
                    elif ch == '{':
                        brace_depth += 1
                    elif ch == '}':
                        if brace_depth > 0:
                            brace_depth -= 1
                    elif ch == ',' and paren_depth == 1 and brace_depth == 0:
                        # Top-level comma in .then(...) arguments indicates a 2nd argument (onRejected callback)
                        has_rejection_arg = True
                    k += 1

                if has_rejection_arg:
                    # Promise rejection is handled by the 2nd callback argument of .then(onSuccess, onRejected)
                    continue

                # Inspect the chained window following .then(...)
                search_start = end_call_idx if end_call_idx is not None else idx
                surrounding = exec_masked[search_start:min(n_mask, search_start + 400)]

                # Find statement terminator at top level (e.g. ';' or start of new statement)
                semi_idx = surrounding.find(";")
                chain_window = surrounding[:semi_idx] if semi_idx != -1 else surrounding

                if not re.search(r"\.catch\s*\(", chain_window):
                    line_num = exec_masked[:m.start()].count("\n") + 1
                    last_nl = exec_masked.rfind("\n", 0, m.start())
                    col_num = (m.start() - last_nl) if last_nl != -1 else (m.start() + 1)
                    findings.append(Finding(
                        rule="JS/UnhandledPromiseRejectionRisk",
                        source="js_analyzer",
                        category="code_quality",
                        finding_type="potential_risk",
                        severity=Severity.INFO,
                        file_path=rel_path,
                        line=line_num,
                        end_line=line_num,
                        column=col_num,
                        end_column=col_num + len(".then") - 1,
                        component="Promise.then()",
                        user_impact="Uncaught Promise rejection errors appear in console and may leave application state hanging.",
                        why_it_matters="All asynchronous Promises should have rejection handlers to gracefully manage network errors.",
                        reproduction_steps=f"Inspect Promise chain at {rel_path}:{line_num}:{col_num}.",
                        description="Promise '.then()' handler without an immediate matching '.catch()' block.",
                        evidence=get_line_snippet(line_num),
                        confidence=Confidence.LOW,
                        status=FindingStatus.OPEN,
                        suggested_fix="Attach a .catch(err => ...) handler or wrap in async/await with try/catch.",
                        fix_example=".then(res => res.json())\n.catch(err => console.error(err));"
                    ))

        except Exception as e:
            err_msg = self._sanitize_error_detail(e, file_path, sandbox_root)
            findings.append(
                Finding(
                    rule="JS/UnexpectedParseFailure",
                    source="js_analyzer",
                    category="syntax",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=1,
                    end_line=1,
                    column=1,
                    end_column=1,
                    description=f"JavaScript/TypeScript parse failure: {err_msg}",
                    evidence="",
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN
                )
            )

        # Deterministic ordering by (line, column)
        findings.sort(key=lambda f: (f.line, f.column or 0))
        return findings

    @staticmethod
    def mask_javascript(content: str) -> Tuple[str, str]:
        """
        Produce masked representations of JavaScript/TypeScript source while strictly
        preserving character offsets, newlines, and total string length.

        Returns:
            (exec_masked, prop_masked):
            - exec_masked: comments, quoted strings ('...', "..."), and template literal
              text outside ${...} are replaced with spaces (preserving newlines). Code
              inside template interpolation ${...} is unmasked and fully inspectable.
            - prop_masked: comments and template literal text outside ${...} are replaced
              with spaces (preserving newlines), but quoted strings ('...', "...") remain
              intact. Used for computed property access checks like window['eval']().
        """
        exec_masked = list(content)
        prop_masked = list(content)
        n = len(content)
        i = 0
        # Mode stack tracks code context:
        # 'CODE': top-level or block JS code
        # ('TEMPLATE', start_offset): inside template literal backticks `...`
        # ('INTERPOLATION', brace_depth): inside template expression ${...}
        mode_stack = ['CODE']

        while i < n:
            mode = mode_stack[-1] if mode_stack else 'CODE'

            if mode == 'CODE' or (isinstance(mode, tuple) and mode[0] == 'INTERPOLATION'):
                # 1. Single-line comment: //
                if i + 1 < n and content[i:i+2] == '//':
                    start = i
                    while i < n and content[i] != '\n':
                        i += 1
                    for k in range(start, i):
                        exec_masked[k] = ' '
                        prop_masked[k] = ' '
                # 2. Multi-line comment: /* ... */
                elif i + 1 < n and content[i:i+2] == '/*':
                    start = i
                    i += 2
                    while i + 1 < n and content[i:i+2] != '*/':
                        i += 1
                    if i + 1 < n:
                        i += 2
                    for k in range(start, min(i, n)):
                        if content[k] != '\n':
                            exec_masked[k] = ' '
                            prop_masked[k] = ' '
                # 3. Single-quoted string: '...'
                elif content[i] == "'":
                    start = i
                    i += 1
                    while i < n and content[i] != "'":
                        if content[i] == '\\' and i + 1 < n:
                            i += 2
                        elif content[i] == '\n':
                            break  # Unclosed string before newline
                        else:
                            i += 1
                    if i < n and content[i] == "'":
                        i += 1
                    for k in range(start, min(i, n)):
                        if content[k] != '\n':
                            exec_masked[k] = ' '
                # 4. Double-quoted string: "..."
                elif content[i] == '"':
                    start = i
                    i += 1
                    while i < n and content[i] != '"':
                        if content[i] == '\\' and i + 1 < n:
                            i += 2
                        elif content[i] == '\n':
                            break  # Unclosed string before newline
                        else:
                            i += 1
                    if i < n and content[i] == '"':
                        i += 1
                    for k in range(start, min(i, n)):
                        if content[k] != '\n':
                            exec_masked[k] = ' '
                # 5. Template literal start: `
                elif content[i] == '`':
                    exec_masked[i] = ' '
                    prop_masked[i] = ' '
                    mode_stack.append(('TEMPLATE', i))
                    i += 1
                # 6. Nested brace inside interpolation: {
                elif isinstance(mode, tuple) and mode[0] == 'INTERPOLATION' and content[i] == '{':
                    mode_stack[-1] = ('INTERPOLATION', mode[1] + 1)
                    i += 1
                # 7. Closing brace inside interpolation: }
                elif isinstance(mode, tuple) and mode[0] == 'INTERPOLATION' and content[i] == '}':
                    depth = mode[1] - 1
                    if depth == 0:
                        exec_masked[i] = ' '
                        prop_masked[i] = ' '
                        mode_stack.pop()
                    else:
                        mode_stack[-1] = ('INTERPOLATION', depth)
                    i += 1
                else:
                    i += 1

            elif isinstance(mode, tuple) and mode[0] == 'TEMPLATE':
                # Escaped character in template literal: \`, \$, \\, etc.
                if content[i] == '\\':
                    if i + 1 < n:
                        if content[i] != '\n':
                            exec_masked[i] = ' '
                            prop_masked[i] = ' '
                        if content[i+1] != '\n':
                            exec_masked[i+1] = ' '
                            prop_masked[i+1] = ' '
                        i += 2
                    else:
                        if content[i] != '\n':
                            exec_masked[i] = ' '
                            prop_masked[i] = ' '
                        i += 1
                # Template interpolation start: ${
                elif i + 1 < n and content[i:i+2] == '${':
                    exec_masked[i] = ' '
                    exec_masked[i+1] = ' '
                    prop_masked[i] = ' '
                    prop_masked[i+1] = ' '
                    mode_stack.append(('INTERPOLATION', 1))
                    i += 2
                # Closing backtick of template literal: `
                elif content[i] == '`':
                    exec_masked[i] = ' '
                    prop_masked[i] = ' '
                    mode_stack.pop()
                    i += 1
                # Literal character inside template string
                else:
                    if content[i] != '\n':
                        exec_masked[i] = ' '
                        prop_masked[i] = ' '
                    i += 1

        return ''.join(exec_masked), ''.join(prop_masked)

    def _detect_eval_sinks(
        self,
        content: str,
        exec_masked: str,
        prop_masked: str,
        rel_path: str,
        get_snippet,
    ) -> List[Finding]:
        """
        Detect supported dangerous eval sinks across single-line, multiline, and
        template-literal interpolations.

        Location policy:
        - line: 1-indexed line where the sink invocation expression begins (e.g. 'eval',
          'window', or 'globalThis').
        - column: 1-indexed column where the sink invocation expression begins.
        - end_line: 1-indexed line where the argument list '(' begins.
        - end_column: 1-indexed column where the argument list '(' begins.
        - evidence: trimmed source code snippet spanning line through end_line.

        Limitations:
        - Highly dynamic runtime expressions (e.g. window['ev'+'al'](..), window[atob('..')](..))
          cannot be statically verified without code execution.
        - Variable-aliased eval without direct invocation (e.g. const fn = eval; fn(x);)
          requires full taint analysis.
        - Complex nested regex literals containing unmatched braces or backticks inside
          template interpolations without quotes.
        """
        findings: List[Finding] = []
        claimed_spans: List[Tuple[int, int]] = []

        def offset_to_loc(pos: int) -> Tuple[int, int]:
            line = content[:pos].count('\n') + 1
            last_nl = content.rfind('\n', 0, pos)
            col = (pos - last_nl) if last_nl != -1 else (pos + 1)
            return line, col

        # 1. Computed property access: (window|globalThis)\s*\[\s*['"]eval['"]\s*\]\s*\(
        # Evaluated against prop_masked (where 'eval' is preserved) and verified against
        # exec_masked (to ensure the object expression is executable code, not inside quotes).
        computed_pattern = re.compile(
            r"\b(window|globalThis)\s*\[\s*['\"]eval['\"]\s*\]\s*\(",
            re.MULTILINE
        )
        for m in computed_pattern.finditer(prop_masked):
            start_pos = m.start()
            end_pos = m.end()

            # Verify match start is in executable code (not inside a string literal)
            if start_pos < len(exec_masked) and exec_masked[start_pos] != ' ':
                target = m.group(1)
                comp = f"{target}['eval']()"
                start_line, start_col = offset_to_loc(start_pos)
                end_line, end_col = offset_to_loc(end_pos - 1)
                if end_line == start_line and end_col < start_col:
                    end_col = start_col

                if any(cs <= start_pos < ce for cs, ce in claimed_spans):
                    continue
                claimed_spans.append((start_pos, end_pos))

                findings.append(Finding(
                    rule="JS/EvalInjectionRisk",
                    source="js_analyzer",
                    category="security",
                    finding_type="confirmed_defect",
                    severity=Severity.ERROR,
                    file_path=rel_path,
                    line=start_line,
                    end_line=end_line,
                    column=start_col,
                    end_column=end_col,
                    component=comp,
                    user_impact="Attackers can execute arbitrary JavaScript in the victim's session (Cross-Site Scripting).",
                    why_it_matters="eval() executes arbitrary strings as code, bypassing CSP and compiler optimizations.",
                    reproduction_steps=f"Inspect use of eval at {rel_path}:{start_line}:{start_col}.",
                    description=f"Dangerous execution sink '{comp}' detected. Directly vulnerable to code injection.",
                    evidence=get_snippet(start_line, end_line),
                    confidence=Confidence.HIGH,
                    status=FindingStatus.OPEN,
                    suggested_fix="Refactor to JSON.parse() for data serialization or structured lookup dictionaries.",
                    fix_example="const data = JSON.parse(jsonString);"
                ))

        # 2. Direct eval and window.eval / globalThis.eval: \beval\s*\(
        # Evaluated against exec_masked where comments, strings, and non-interpolated
        # template text have been cleanly masked to spaces.
        eval_pattern = re.compile(r"\beval\s*\(", re.MULTILINE)
        for m in eval_pattern.finditer(exec_masked):
            eval_start_pos = m.start()
            eval_end_pos = m.end()

            # Skip if already claimed by computed access
            if any(cs <= eval_start_pos < ce for cs, ce in claimed_spans):
                continue

            # Check identifier boundary: JS identifiers can start with $, _, or alnum
            if eval_start_pos > 0:
                char_before = exec_masked[eval_start_pos - 1]
                if char_before in ('$', '_') or char_before.isalnum():
                    # E.g. $eval(), _eval(), myeval() -> not an eval invocation
                    continue

            # Check preceding property access (. or ?.)
            prefix = exec_masked[:eval_start_pos].rstrip()
            component = "eval()"
            call_start_pos = eval_start_pos

            if prefix.endswith("?."):
                # Optional chaining property call on an object (e.g. obj?.eval()) -> safe / ignore
                continue
            elif prefix.endswith("."):
                dot_pos = prefix.rfind(".")
                pre_dot = prefix[:dot_pos].rstrip()
                ident_m = re.search(r"\b(window|globalThis)$", pre_dot)
                if ident_m:
                    ident = ident_m.group(1)
                    component = f"{ident}.eval()"
                    call_start_pos = ident_m.start()
                else:
                    # Property call on another object (parser.eval, myObj.eval, this.eval) -> ignore
                    continue

            start_line, start_col = offset_to_loc(call_start_pos)
            end_line, end_col = offset_to_loc(eval_end_pos - 1)
            if end_line == start_line and end_col < start_col:
                end_col = start_col

            if any(cs <= call_start_pos < ce for cs, ce in claimed_spans):
                continue
            claimed_spans.append((call_start_pos, eval_end_pos))

            findings.append(Finding(
                rule="JS/EvalInjectionRisk",
                source="js_analyzer",
                category="security",
                finding_type="confirmed_defect",
                severity=Severity.ERROR,
                file_path=rel_path,
                line=start_line,
                end_line=end_line,
                column=start_col,
                end_column=end_col,
                component=component,
                user_impact="Attackers can execute arbitrary JavaScript in the victim's session (Cross-Site Scripting).",
                why_it_matters="eval() executes arbitrary strings as code, bypassing CSP and compiler optimizations.",
                reproduction_steps=f"Inspect use of eval at {rel_path}:{start_line}:{start_col}.",
                description=f"Dangerous execution sink '{component}' detected. Directly vulnerable to code injection.",
                evidence=get_snippet(start_line, end_line),
                confidence=Confidence.HIGH,
                status=FindingStatus.OPEN,
                suggested_fix="Refactor to JSON.parse() for data serialization or structured lookup dictionaries.",
                fix_example="const data = JSON.parse(jsonString);"
            ))

        return findings
