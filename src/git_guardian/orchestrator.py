"""Orchestrator that wires the 3-tier analysis pipeline together.

Flow:
    git diff → [Tier 1: regex rules] → [Tier 2: Python AST] → [Tier 3: LLM Agent] → report

Each tier produces Finding objects that are merged, deduplicated, and ranked.
"""

from __future__ import annotations

import logging

from git_guardian.agent import SecurityAgent
from git_guardian.git_ops import get_diff, get_repo_root
from git_guardian.rules import Finding, SEVERITY_ORDER
from git_guardian.rules.ast_checker import scan_python_file
from git_guardian.rules.patterns import scan_large_files, scan_patterns
from git_guardian.rules.secrets import scan_secrets

logger = logging.getLogger(__name__)


class Orchestrator:
    """Coordinates Tier 1, Tier 2, and Tier 3 analysis of a git diff."""

    def __init__(self, enable_llm: bool = True) -> None:
        self.enable_llm = enable_llm
        self.repo_root = get_repo_root()
        self._agent: SecurityAgent | None = None

    @property
    def agent(self) -> SecurityAgent:
        if self._agent is None:
            self._agent = SecurityAgent(repo_root=self.repo_root)
        return self._agent

    def run(self, staged: bool = False) -> list[Finding]:
        """Run the full 3-tier analysis pipeline.

        Args:
            staged: If True, only check staged changes (pre-commit mode).

        Returns:
            Deduplicated, ranked list of security findings.
        """
        diff_text = get_diff(staged=staged)

        if not diff_text.strip():
            logger.info("No diff to analyze (working tree clean).")
            return []

        # ── Tier 1: Regex-based checks ──────────────────────────────────
        tier1_findings: list[Finding] = []
        tier1_findings.extend(scan_secrets(diff_text))
        tier1_findings.extend(scan_patterns(diff_text))
        tier1_findings.extend(scan_large_files(diff_text))

        # ── Tier 2: AST-based checks (Python files only) ────────────────
        tier2_findings: list[Finding] = self._run_tier2(diff_text)

        prior_findings = tier1_findings + tier2_findings

        # ── Tier 3: LLM agent ───────────────────────────────────────────
        tier3_findings: list[Finding] = []
        if self.enable_llm:
            try:
                tier3_findings = self.agent.analyze(diff_text, prior_findings)
            except Exception as exc:
                logger.error("Tier 3 (LLM) analysis failed: %s", exc)

        # ── Merge, deduplicate, and rank ─────────────────────────────────
        all_findings = self._merge(prior_findings, tier3_findings)
        all_findings.sort(key=_severity_sort_key)
        return all_findings

    def _run_tier2(self, diff_text: str) -> list[Finding]:
        """Run AST-based checks on changed Python files."""
        findings: list[Finding] = []
        changed_files = _extract_changed_files(diff_text)
        python_files = [f for f in changed_files if f.endswith(".py")]

        for file_path in python_files:
            try:
                source = _read_repo_file(file_path, self.repo_root)
            except Exception:
                continue

            if not source:
                continue

            for finding in scan_python_file(source):
                finding.file_path = file_path
                findings.append(finding)

        return findings

    @staticmethod
    def _merge(
        tier1_2: list[Finding], tier3: list[Finding]
    ) -> list[Finding]:
        """Merge findings from all tiers, removing duplicates.

        Tier 3 (LLM) findings that match a Tier 1/2 finding by dedup key
        are dropped — the rule-based finding takes precedence.
        """
        seen: set[tuple[str, int, str]] = set()
        merged: list[Finding] = []

        for f in tier1_2:
            key = f.dedup_key
            if key not in seen:
                seen.add(key)
                merged.append(f)

        for f in tier3:
            key = f.dedup_key
            if key not in seen:
                seen.add(key)
                merged.append(f)

        return merged


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _severity_sort_key(finding: Finding) -> int:
    """Sort key: critical first, then high, medium, low."""
    return SEVERITY_ORDER.get(finding.severity, 99)


def _extract_changed_files(diff_text: str) -> list[str]:
    """Extract changed file paths from a unified diff."""
    files: list[str] = []
    for line in diff_text.split("\n"):
        if line.startswith("+++ b/"):
            file_path = line[6:]
            if file_path != "/dev/null":
                files.append(file_path)
    return files


def _read_repo_file(file_path: str, repo_root) -> str:
    """Read a file from the repository root, or return empty string."""
    full_path = repo_root / file_path
    try:
        return full_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
