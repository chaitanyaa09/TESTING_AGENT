"""Safe static visual-risk analyzer.

Strictly non-executing. Synthesizes static layout patterns from HTML and CSS
into visual risk hypotheses.

CRITICAL INVARIANT:
Never labels any static finding as a confirmed rendered visual defect.
All findings emitted or classified by this analyzer are marked as
`potential_risk` with explicit disclaimers that browser rendering was NOT performed.
"""
from pathlib import Path
from typing import List
from backend.app.models.findings import Confidence, Finding, FindingStatus, Severity


class VisualRiskAnalyzer:
    """Evaluates static layout risks without executing browsers or modifying host state."""

    def evaluate_risks(
        self,
        html_findings: List[Finding],
        css_findings: List[Finding]
    ) -> List[Finding]:
        """Filters and augments visual risk findings, ensuring truthful labeling."""
        visual_findings: List[Finding] = []

        for f in html_findings + css_findings:
            if f.category == "visual_risk":
                # Ensure it is strictly labeled as potential_risk
                f.finding_type = "potential_risk"
                if not f.why_it_matters.endswith("(Rendered verification not performed)"):
                    f.why_it_matters = (
                        f"{f.why_it_matters} Note: Static risk hypothesis only; "
                        "rendered visual inspection was not performed because isolated execution is not enabled."
                    )
                visual_findings.append(f)

        return visual_findings
