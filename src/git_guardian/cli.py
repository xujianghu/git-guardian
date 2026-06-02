"""CLI entry point for git-guardian."""

import click

from git_guardian.orchestrator import Orchestrator
from git_guardian.report import ReportFormatter


@click.group()
def main():
    """Git Guardian - AI-powered Git commit security checker."""


@main.command()
@click.option(
    "--staged", is_flag=True, help="Only check staged changes (pre-commit mode)."
)
@click.option(
    "--json", "json_output", is_flag=True, help="Output results as JSON."
)
@click.option(
    "--no-llm", is_flag=True, help="Skip LLM analysis, only run rule-based checks."
)
def check(staged: bool, json_output: bool, no_llm: bool):
    """Check the current git diff for security issues."""
    orch = Orchestrator(enable_llm=not no_llm)
    findings = orch.run(staged=staged)

    formatter = ReportFormatter()
    if json_output:
        formatter.print_json(findings)
    else:
        formatter.print_rich(findings)

    if findings:
        raise SystemExit(1)
