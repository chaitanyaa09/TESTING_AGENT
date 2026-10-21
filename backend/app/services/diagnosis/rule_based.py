"""Rule-based and stack trace correlation diagnosis provider (No LLM required)."""
import re
from pathlib import Path
from typing import List, Optional, Tuple
from backend.app.models.diagnosis import DiagnosisRequest, DiagnosisResponse, StackFrameInfo
from backend.app.models.findings import Finding, Severity
from backend.app.models.summary import ProjectSummary
from backend.app.services.diagnosis.base import DiagnosisProvider

# Regex for standard Python stack trace frame: File "...", line 123, in foo
FRAME_PATTERN = re.compile(
    r'File\s+["\'](?P<file>.+?)["\'],\s+line\s+(?P<line>\d+)(?:,\s+in\s+(?P<func>\S+))?',
    re.IGNORECASE
)

# Regex for exception line: ExceptionType: message
EXCEPTION_PATTERN = re.compile(
    r'^(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning|Interrupt|Exit)):\s*(?P<msg>.*)$',
    re.MULTILINE
)


class RuleBasedDiagnosisProvider(DiagnosisProvider):
    """
    Deterministic diagnosis provider.
    Parses stack traces, extracts frames, maps errors to local project files,
    and correlates with AST/Ruff findings without hallucinating.
    """

    @property
    def name(self) -> str:
        return "rule-based"

    @property
    def is_llm_powered(self) -> bool:
        return False

    async def diagnose(
        self,
        request: DiagnosisRequest,
        findings: List[Finding],
        project_summary: ProjectSummary,
        sandbox_path: Optional[Path] = None,
    ) -> DiagnosisResponse:
        error_desc = (request.error_description or "").strip()
        stack_trace = (request.stack_trace or "").strip()

        sensitive_excluded = []
        if getattr(project_summary, "inventory", None) and project_summary.inventory:
            sensitive_excluded = project_summary.inventory.excluded_sensitive_files

        if not error_desc and not stack_trace:
            return DiagnosisResponse(
                provider=self.name,
                is_llm_powered=self.is_llm_powered,
                status_message="No error description or stack trace was provided.",
                ai_execution_status="unavailable",
                diagnosis_summary="No runtime error or stack trace was submitted for diagnosis.",
                recommendations=[
                    "Provide an error description or paste a Python traceback to correlate with project findings."
                ],
                sensitive_files_excluded=sensitive_excluded,
                configuration_instructions=(
                    "To enable genuine AI diagnosis: configure LLM_PROVIDER=openai and LLM_API_KEY in backend/.env, "
                    "and check the consent box in the upload form."
                )
            )

        extracted_frames: List[StackFrameInfo] = []
        exc_type: Optional[str] = None
        exc_msg: Optional[str] = None

        if stack_trace:
            extracted_frames, exc_type, exc_msg = self._parse_stack_trace(stack_trace)

        # Correlate frames and error description with project findings
        matched_findings = self._correlate_findings(
            extracted_frames,
            exc_type,
            exc_msg,
            error_desc,
            findings,
            project_summary.supported_files
        )

        # Generate factual diagnostic summary and recommendations
        summary_text, recommendations = self._generate_summary(
            extracted_frames,
            exc_type,
            exc_msg,
            error_desc,
            matched_findings,
            findings
        )

        # Build investigated issues from deterministic evidence
        from backend.app.models.diagnosis import InvestigatedIssue
        investigated_issues: List[InvestigatedIssue] = []
        target_findings = matched_findings or [f for f in findings if f.severity == Severity.ERROR]
        for f in target_findings[:5]:
            is_frame_match = any(fr.file_path.endswith(f.file_path) or Path(fr.file_path).name == Path(f.file_path).name for fr in extracted_frames)
            investigated_issues.append(
                InvestigatedIssue(
                    title=f"Static {f.rule} detected in {f.file_path}",
                    impact=(
                        "Prevents module loading or causes runtime syntax exception"
                        if f.severity == Severity.ERROR
                        else "Causes unexpected behavior, style discrepancy, or lint notice"
                    ),
                    root_cause=f"Deterministic analyzer identified: {f.description}",
                    is_root_cause_confirmed=True,
                    evidence=f.evidence,
                    file_path=f.file_path,
                    line_start=f.line,
                    line_end=f.end_line or f.line,
                    recommended_fix=f.suggested_fix or f"Review line {f.line} in {f.file_path}",
                    severity=f.severity,
                    confidence=f.confidence,
                    verification_status="confirmed_static",
                    reproduction_status="traceback_correlated" if is_frame_match else "static_only",
                    missing_info_or_tests="Run pytest unit tests after applying fix to confirm resolution."
                )
            )

        return DiagnosisResponse(
            provider=self.name,
            is_llm_powered=False,
            status_message=(
                "No external LLM provider configured. Deterministic rule-based analysis executed."
            ),
            ai_execution_status="unavailable",
            parsed_exception_type=exc_type,
            parsed_exception_message=exc_msg,
            extracted_frames=extracted_frames,
            matched_findings=matched_findings,
            diagnosis_summary=summary_text,
            recommendations=recommendations,
            investigated_issues=investigated_issues,
            sensitive_files_excluded=sensitive_excluded,
            configuration_instructions=(
                "To enable genuine AI diagnosis: configure LLM_PROVIDER=openai and LLM_API_KEY in backend/.env, "
                "and check the consent box in the upload form."
            )
        )

    def _parse_stack_trace(
        self, trace_text: str
    ) -> Tuple[List[StackFrameInfo], Optional[str], Optional[str]]:
        frames: List[StackFrameInfo] = []
        lines = trace_text.splitlines()

        for i, line in enumerate(lines):
            match = FRAME_PATTERN.search(line)
            if match:
                file_str = match.group("file").replace("\\", "/")
                line_no = int(match.group("line"))
                func = match.group("func")
                code_snippet = None
                if i + 1 < len(lines) and not lines[i + 1].strip().startswith("File "):
                    code_snippet = lines[i + 1].strip()

                frames.append(
                    StackFrameInfo(
                        file_path=file_str,
                        line=line_no,
                        function=func,
                        code_line=code_snippet
                    )
                )

        # Match exception line
        exc_match = EXCEPTION_PATTERN.search(trace_text)
        exc_type = exc_match.group("type") if exc_match else None
        exc_msg = exc_match.group("msg").strip() if exc_match else None

        return frames, exc_type, exc_msg

    def _correlate_findings(
        self,
        frames: List[StackFrameInfo],
        exc_type: Optional[str],
        exc_msg: Optional[str],
        error_desc: str,
        findings: List[Finding],
        project_files: List[str]
    ) -> List[Finding]:
        matched: List[Finding] = []
        seen_keys = set()

        for frame in frames:
            frame_filename = Path(frame.file_path).name
            for f in findings:
                f_name = Path(f.file_path).name
                key = (f.file_path, f.line, f.rule)
                # Exact path match or filename match
                if (f.file_path in frame.file_path or f_name == frame_filename) and key not in seen_keys:
                    # Check line proximity
                    if abs(f.line - frame.line) <= 3:
                        matched.append(f)
                        seen_keys.add(key)

        # Check keyword correlation from natural language description
        if error_desc:
            desc_lower = error_desc.lower()
            for f in findings:
                key = (f.file_path, f.line, f.rule)
                if key in seen_keys:
                    continue
                f_name = Path(f.file_path).name.lower()
                if f_name in desc_lower or f.file_path.lower() in desc_lower:
                    matched.append(f)
                    seen_keys.add(key)
                elif f.severity == Severity.ERROR and any(
                    kw in desc_lower for kw in ["syntax", "indent", "colon", "paren", "import", "crash"]
                ):
                    matched.append(f)
                    seen_keys.add(key)

        return matched

    def _generate_summary(
        self,
        frames: List[StackFrameInfo],
        exc_type: Optional[str],
        exc_msg: Optional[str],
        error_desc: str,
        matched_findings: List[Finding],
        all_findings: List[Finding]
    ) -> Tuple[str, List[str]]:
        summary_parts = []
        recommendations: List[str] = []

        if exc_type:
            summary_parts.append(f"Detected runtime exception '{exc_type}'" + (f": {exc_msg}" if exc_msg else "") + ".")
        elif error_desc:
            summary_parts.append(f"User reported issue: \"{error_desc}\".")

        if frames:
            summary_parts.append(f"Traceback contained {len(frames)} execution frame(s).")
            last_frame = frames[-1]
            summary_parts.append(f"Originating frame points to '{last_frame.file_path}' at line {last_frame.line}.")

        if matched_findings:
            summary_parts.append(
                f"Found {len(matched_findings)} static finding(s) directly correlated with the reported error/frames."
            )
            for mf in matched_findings[:3]:
                recommendations.append(
                    f"Fix {mf.rule} in '{mf.file_path}' at line {mf.line}: {mf.description}"
                    + (f" -> Suggestion: {mf.suggested_fix}" if mf.suggested_fix else "")
                )
        else:
            errors = [f for f in all_findings if f.severity == Severity.ERROR]
            if errors:
                summary_parts.append(
                    f"No direct traceback frame matched, but {len(errors)} critical syntax/lint error(s) exist in the project."
                )
                for err in errors[:3]:
                    recommendations.append(
                        f"Review critical error in '{err.file_path}' line {err.line} ({err.rule}): {err.description}"
                    )
            else:
                summary_parts.append("No syntax or fatal static errors detected matching this description.")
                recommendations.append("Ensure project dependencies are installed and configuration matches environment requirements.")

        return " ".join(summary_parts), recommendations
