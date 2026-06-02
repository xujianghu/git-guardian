"""Report formatter — Rich-based terminal output and JSON output."""

from __future__ import annotations

import json

from git_guardian.rules.types import SEVERITY_CRITICAL, SEVERITY_HIGH, Finding

_RICH_IMPORT_ERROR: str | None = None
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError as exc:
    _RICH_IMPORT_ERROR = str(exc)
    Console = None  # type: ignore[assignment]
    Panel = None    # type: ignore[assignment]
    Table = None    # type: ignore[assignment]
    Text = None     # type: ignore[assignment]

SEVERITY_COLORS: dict[str, str] = {
    SEVERITY_CRITICAL: "bold red",
    SEVERITY_HIGH: "red",
    "medium": "yellow",
    "low": "dim",
}

SEVERITY_ICONS: dict[str, str] = {
    SEVERITY_CRITICAL: "☢",   # ☢
    SEVERITY_HIGH: "⚠",       # ⚠
    "medium": "⚡",            # ⚡
    "low": "ℹ",               # ℹ
}

CATEGORY_COLORS: dict[str, str] = {
    "secret": "bold red",
    "sql_injection": "bold red",
    "command_injection": "bold red",
    "insecure_deserialization": "red",
    "hardcoded_config": "red",
    "dangerous_pattern": "yellow",
    "open_redirect": "yellow",
    "large_file": "dim",
}


class ReportFormatter:
    """Formats and prints security findings to the terminal or as JSON."""

    def __init__(self) -> None:
        if Console is None:
            raise RuntimeError(
                f"The 'rich' package is required for terminal output: "
                f"{_RICH_IMPORT_ERROR}"
            )
        self.console = Console()

    def print_rich(self, findings: list[Finding]) -> None:
        """Print findings as a Rich-formatted table with color coding."""
        if not findings:
            self.console.print(
                Panel(
                    "[bold green]✓ No security issues found![/]",
                    title="Git Guardian",
                )
            )
            return

        total = len(findings)
        critical = sum(1 for f in findings if f.severity == SEVERITY_CRITICAL)
        high = sum(1 for f in findings if f.severity == SEVERITY_HIGH)

        summary_text = Text()
        if critical:
            summary_text.append(f" {critical} critical", style="bold red")
        if high:
            summary_text.append(f" {high} high", style="red")
        remaining = total - critical - high
        if remaining:
            summary_text.append(f" {remaining} other")

        self.console.print(
            Panel(
                summary_text,
                title=f"[bold]Git Guardian — {total} issue{'s' if total != 1 else ''} found[/]",
                border_style="red" if critical else "yellow",
            )
        )
        self.console.print()

        table = Table(show_header=True, header_style="bold", expand=True)
        table.add_column("#", width=4, style="dim")
        table.add_column("Severity", width=10)
        table.add_column("Category", width=18)
        table.add_column("Location", width=30)
        table.add_column("Message", ratio=1)

        for i, f in enumerate(findings, 1):
            sev_style = SEVERITY_COLORS.get(f.severity, "")
            icon = SEVERITY_ICONS.get(f.severity, "")
            location = (
                f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            )

            table.add_row(
                str(i),
                Text(f"{icon} {f.severity}", style=sev_style),
                Text(f.category, style=CATEGORY_COLORS.get(f.category, "")),
                location,
                f.message,
            )

        self.console.print(table)
        self.console.print()

        if critical > 0:
            self.console.print(
                "  [bold red]⚠ Commit blocked: critical issues must be resolved.[/]"
            )
        elif high > 0:
            self.console.print(
                "  [yellow]⚠ Review recommended: high-severity issues found.[/]"
            )

    def print_json(self, findings: list[Finding]) -> None:
        """Print findings as a formatted JSON string."""
        data = [
            {
                "file_path": f.file_path,
                "line_number": f.line_number,
                "severity": f.severity,
                "category": f.category,
                "message": f.message,
                "snippet": f.snippet,
                "source": f.source,
            }
            for f in findings
        ]
        self.console.print(json.dumps(data, indent=2, ensure_ascii=False))
