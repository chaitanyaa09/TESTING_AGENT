"""Genuine OpenAI LLM diagnosis provider with architectural inventory, strict schema validation, path verification, and fallback."""
import json
import logging
import os
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field

from backend.app.config import settings
from backend.app.models.diagnosis import (
    ConnectedEntity,
    DiagnosisRequest,
    DiagnosisResponse,
    InvestigatedIssue,
    StackFrameInfo,
)
from backend.app.models.findings import Confidence, Finding, Severity
from backend.app.models.summary import ProjectInventory, ProjectSummary
from backend.app.services.diagnosis.base import DiagnosisProvider
from backend.app.services.diagnosis.rule_based import RuleBasedDiagnosisProvider
from backend.app.services.project_inventory import ProjectInventoryBuilder

logger = logging.getLogger(__name__)


class LLMConnectedEntity(BaseModel):
    file_path: str
    symbol_or_function: Optional[str] = None
    reason: str


class LLMInvestigatedIssue(BaseModel):
    """Raw issue schema produced by the LLM."""
    title: str = Field(..., description="What is wrong")
    impact: str = Field(..., description="User or developer impact")
    root_cause: str = Field(..., description="Root cause explanation or explicitly labelled likely cause")
    is_root_cause_confirmed: bool = Field(False, description="True if proven by static parser/traceback, False if hypothesis")
    evidence: str = Field(..., description="Supporting code snippet or finding message")
    file_path: Optional[str] = Field(None, description="Relative file path in project")
    line_start: Optional[int] = Field(None, description="1-indexed line number")
    line_end: Optional[int] = Field(None, description="1-indexed line number")
    connected_entities: List[LLMConnectedEntity] = Field(default_factory=list)
    recommended_fix: str = Field(..., description="Concrete steps or proposed code change")
    severity: str = Field("error")
    confidence: str = Field("high")
    verification_status: str = Field("plausible_hypothesis")
    reproduction_status: str = Field("static_only")
    missing_info_or_tests: Optional[str] = Field(None, description="Missing tests or info needed to confirm")


class LLMStructuredOutput(BaseModel):
    """Schema for validating LLM diagnosis output."""
    diagnosis_summary: str = Field(..., description="Factual analysis of the reported error based on evidence")
    investigated_issues: List[LLMInvestigatedIssue] = Field(default_factory=list, description="Investigated root causes")
    recommendations: List[str] = Field(default_factory=list, description="Actionable recommended fix steps")


class OpenAIDiagnosisProvider(DiagnosisProvider):
    """
    Genuine OpenAI LLM diagnosis provider.
    - Uses official OpenAI Python SDK (AsyncOpenAI).
    - Reads credentials strictly from server environment variables.
    - Excludes sensitive credentials/.env files from prompt context.
    - Enforces bounded timeouts (10s) and bounded token generation.
    - Validates model output against strict Pydantic schema.
    - Verifies returned file paths and line ranges against real project files.
    - Falls back to RuleBasedDiagnosisProvider on any error without losing findings.
    - Never invents execution results or claims unperformed runtime tests.
    """

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self._api_key = api_key or settings.LLM_API_KEY or os.environ.get("OPENAI_API_KEY")
        self._model = model or settings.LLM_MODEL or "gpt-4o-mini"
        self._rule_based_fallback = RuleBasedDiagnosisProvider()

    @property
    def name(self) -> str:
        return f"openai ({self._model})"

    @property
    def is_llm_powered(self) -> bool:
        return True

    def is_configured(self) -> bool:
        """Returns True if a valid API key is present in environment."""
        return bool(self._api_key and self._api_key.strip())

    async def diagnose(
        self,
        request: DiagnosisRequest,
        findings: List[Finding],
        project_summary: ProjectSummary,
        sandbox_path: Optional[Path] = None,
    ) -> DiagnosisResponse:
        # If API key is not configured, fall back immediately to rule-based analysis
        if not self.is_configured():
            fallback_res = await self._rule_based_fallback.diagnose(
                request, findings, project_summary, sandbox_path=sandbox_path
            )
            fallback_res.status_message = (
                "OpenAI provider selected, but no API key was configured in server environment variables. "
                "Executed deterministic rule-based diagnosis."
            )
            fallback_res.ai_execution_status = "unavailable"
            fallback_res.is_llm_powered = False
            fallback_res.configuration_instructions = (
                "To enable genuine AI diagnosis: set LLM_PROVIDER=openai and LLM_API_KEY in backend/.env, "
                "and ensure user consent is granted."
            )
            return fallback_res

        # Extract deterministic traceback frames first so we never lose factual stack frames
        extracted_frames: List[StackFrameInfo] = []
        exc_type: Optional[str] = None
        exc_msg: Optional[str] = None
        if request.stack_trace:
            extracted_frames, exc_type, exc_msg = self._rule_based_fallback._parse_stack_trace(
                request.stack_trace
            )

        # Correlate findings deterministically
        matched_findings = self._rule_based_fallback._correlate_findings(
            extracted_frames,
            exc_type,
            exc_msg,
            request.error_description or "",
            findings,
            project_summary.supported_files
        )

        # Ensure project inventory is available
        inventory = getattr(project_summary, "inventory", None)
        if not inventory and sandbox_path:
            builder = ProjectInventoryBuilder(sandbox_path)
            # Find python files
            py_files = [sandbox_path / f for f in project_summary.supported_files if (sandbox_path / f).is_file()]
            inventory = builder.build_inventory(py_files)
            project_summary.inventory = inventory
        elif not inventory:
            inventory = ProjectInventory(
                supported_files=project_summary.supported_files,
                excluded_sensitive_files=[]
            )

        # Build bounded context and filter sensitive files
        sensitive_excluded = inventory.excluded_sensitive_files
        context_truncated = False
        context_size_bytes = 0

        if sandbox_path:
            builder = ProjectInventoryBuilder(sandbox_path)
            context_payload, context_truncated, context_size_bytes = builder.build_bounded_context(
                inventory=inventory,
                findings=findings,
                extracted_frames=extracted_frames,
                error_desc=request.error_description,
                stack_trace=request.stack_trace,
                max_bytes=14000
            )
        else:
            context_payload = {
                "project_overview": {
                    "entry_points": inventory.entry_points,
                    "frameworks": inventory.framework_indicators,
                    "manifest_files": inventory.manifest_files,
                },
                "user_reported_issue": request.error_description,
                "runtime_traceback": request.stack_trace,
                "deterministic_findings": [
                    {
                        "rule": f.rule,
                        "source": f.source,
                        "severity": f.severity.value,
                        "file_path": f.file_path,
                        "line": f.line,
                        "description": f.description,
                        "evidence": f.evidence,
                    }
                    for f in findings[:10]
                ],
                "source_excerpts": [],
            }

        try:
            from openai import AsyncOpenAI

            client = AsyncOpenAI(
                api_key=self._api_key,
                timeout=10.0,  # Strict 10-second bounded timeout
                max_retries=1
            )

            system_prompt = (
                "You are an expert Python static analysis and diagnosis assistant.\n"
                "Analyze the provided traceback, static findings, and source code excerpts to investigate likely root causes.\n\n"
                "STRICT SAFETY & REASONING RULES:\n"
                "1. Base your diagnosis strictly on the provided findings, traceback frames, and code excerpts.\n"
                "2. DO NOT hallucinate imaginary files, functions, lines, test results, or reproduced bugs. Uploaded code was NOT executed.\n"
                "3. If a root cause is proven by an AST/Ruff error or traceback, set is_root_cause_confirmed=true and verification_status='confirmed_static'.\n"
                "4. If a root cause is inferred from code without deterministic proof, set is_root_cause_confirmed=false and verification_status='plausible_hypothesis'.\n"
                "5. Only cite file paths and line ranges that exist in the provided source excerpts.\n"
                "6. Return strictly valid JSON matching this schema:\n"
                "   {\n"
                "     \"diagnosis_summary\": \"high-level explanation\",\n"
                "     \"investigated_issues\": [\n"
                "       {\n"
                "         \"title\": \"What is wrong\",\n"
                "         \"impact\": \"Developer or user impact\",\n"
                "         \"root_cause\": \"Root cause explanation\",\n"
                "         \"is_root_cause_confirmed\": boolean,\n"
                "         \"evidence\": \"exact code line or finding snippet\",\n"
                "         \"file_path\": \"relative/file.py\",\n"
                "         \"line_start\": 1,\n"
                "         \"line_end\": 1,\n"
                "         \"connected_entities\": [{\"file_path\": \"other.py\", \"symbol_or_function\": \"foo\", \"reason\": \"why connected\"}],\n"
                "         \"recommended_fix\": \"concrete steps or fix snippet\",\n"
                "         \"severity\": \"error\" | \"warning\" | \"info\" | \"convention\",\n"
                "         \"confidence\": \"high\" | \"medium\" | \"low\",\n"
                "         \"verification_status\": \"confirmed_static\" | \"plausible_hypothesis\" | \"unverified_claim\",\n"
                "         \"reproduction_status\": \"traceback_correlated\" | \"static_only\" | \"unreproduced\",\n"
                "         \"missing_info_or_tests\": \"tests needed to confirm\"\n"
                "       }\n"
                "     ],\n"
                "     \"recommendations\": [\"action step 1\", \"action step 2\"]\n"
                "   }"
            )

            response = await client.chat.completions.create(
                model=self._model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(context_payload)}
                ],
                response_format={"type": "json_object"},
                max_tokens=900,
                temperature=0.2,
            )

            choice = response.choices[0]
            raw_content = choice.message.content or "{}"
            parsed_json = json.loads(raw_content)
            validated_output = LLMStructuredOutput.model_validate(parsed_json)

            # Post-process and strictly verify returned paths and line numbers
            verified_issues: List[InvestigatedIssue] = []
            for raw_issue in validated_output.investigated_issues:
                v_file, v_lstart, v_lend, v_status = self._verify_path_and_lines(
                    raw_issue.file_path,
                    raw_issue.line_start,
                    raw_issue.line_end,
                    raw_issue.verification_status,
                    project_summary.supported_files,
                    sandbox_path
                )

                # Check if confirmed by AST/Ruff finding
                is_confirmed = raw_issue.is_root_cause_confirmed
                if v_file and v_lstart:
                    if any(f.file_path == v_file and abs(f.line - v_lstart) <= 2 for f in findings):
                        v_status = "confirmed_static"
                        is_confirmed = True

                verified_connected = []
                for ce in raw_issue.connected_entities:
                    if ce.file_path in project_summary.supported_files or (
                        sandbox_path and (sandbox_path / ce.file_path).is_file()
                    ):
                        verified_connected.append(
                            ConnectedEntity(
                                file_path=ce.file_path,
                                symbol_or_function=ce.symbol_or_function,
                                reason=ce.reason
                            )
                        )

                # Normalize severity and confidence enums safely
                try:
                    sev_enum = Severity(raw_issue.severity.lower())
                except Exception:
                    sev_enum = Severity.ERROR
                try:
                    conf_enum = Confidence(raw_issue.confidence.lower())
                except Exception:
                    conf_enum = Confidence.HIGH

                verified_issues.append(
                    InvestigatedIssue(
                        title=raw_issue.title,
                        impact=raw_issue.impact,
                        root_cause=raw_issue.root_cause,
                        is_root_cause_confirmed=is_confirmed,
                        evidence=raw_issue.evidence,
                        file_path=v_file,
                        line_start=v_lstart,
                        line_end=v_lend,
                        connected_entities=verified_connected,
                        recommended_fix=raw_issue.recommended_fix,
                        severity=sev_enum,
                        confidence=conf_enum,
                        verification_status=v_status,
                        reproduction_status=raw_issue.reproduction_status,
                        missing_info_or_tests=raw_issue.missing_info_or_tests,
                    )
                )

            return DiagnosisResponse(
                provider=self.name,
                is_llm_powered=True,
                status_message=f"Deep project investigation generated by {self._model} with verified user consent.",
                ai_execution_status="completed",
                parsed_exception_type=exc_type,
                parsed_exception_message=exc_msg,
                extracted_frames=extracted_frames,
                matched_findings=matched_findings,
                diagnosis_summary=validated_output.diagnosis_summary,
                recommendations=[
                    f"(AI Suggestion) {rec}" if not rec.startswith("(") else rec
                    for rec in validated_output.recommendations
                ],
                investigated_issues=verified_issues,
                sensitive_files_excluded=sensitive_excluded,
                context_truncated=context_truncated,
            )

        except Exception as e:
            # Safe sanitized fallback: log safe exception class name without leaking sensitive data
            error_cls = type(e).__name__
            logger.warning("OpenAI LLM diagnosis encountered error (%s); falling back to rule-based.", error_cls)

            fallback_res = await self._rule_based_fallback.diagnose(
                request, findings, project_summary, sandbox_path=sandbox_path
            )
            fallback_res.status_message = (
                f"OpenAI diagnosis failed ({error_cls}). "
                "Safely fell back to deterministic rule-based diagnosis."
            )
            fallback_res.ai_execution_status = "failed"
            fallback_res.is_llm_powered = False
            fallback_res.sensitive_files_excluded = sensitive_excluded
            fallback_res.context_truncated = context_truncated
            fallback_res.configuration_instructions = (
                f"OpenAI service failed with {error_cls}. Check network connectivity, API key quota, and model name."
            )
            return fallback_res

    def _verify_path_and_lines(
        self,
        file_path: Optional[str],
        line_start: Optional[int],
        line_end: Optional[int],
        status: str,
        supported_files: List[str],
        sandbox_path: Optional[Path],
    ):
        """Validates that cited file paths and line ranges physically exist in the project."""
        if not file_path:
            return None, None, None, "unverified_claim"

        clean_path = file_path.replace("\\", "/").strip().lstrip("/")
        real_file: Optional[Path] = None

        if clean_path in supported_files:
            if sandbox_path:
                real_file = sandbox_path / clean_path
        elif sandbox_path:
            # Check if exists anywhere in sandbox
            cand = sandbox_path / clean_path
            if cand.is_file():
                real_file = cand
            else:
                # Search by filename
                matches = list(sandbox_path.rglob(Path(clean_path).name))
                if matches and matches[0].is_file():
                    real_file = matches[0]
                    clean_path = real_file.relative_to(sandbox_path).as_posix()

        if not real_file or not real_file.is_file():
            # Path does not exist in project; do not hallucinate file or line numbers
            return None, None, None, "unverified_claim"

        # Validate line range
        try:
            total_lines = len(real_file.read_text(encoding="utf-8", errors="replace").splitlines())
        except Exception:
            total_lines = 1000

        valid_start = line_start if (line_start and 1 <= line_start <= total_lines) else None
        valid_end = line_end if (line_end and valid_start and valid_start <= line_end <= total_lines) else valid_start

        return clean_path, valid_start, valid_end, status
