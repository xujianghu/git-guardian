"""Shared types used across all tiers of the analysis pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"

SEVERITY_ORDER: dict[str, int] = {
    SEVERITY_CRITICAL: 0,
    SEVERITY_HIGH: 1,
    SEVERITY_MEDIUM: 2,
    SEVERITY_LOW: 3,
}


@dataclass
class Finding:
    """A security finding detected by any analysis tier."""

    file_path: str
    line_number: int
    severity: str
    category: str
    message: str
    snippet: str
    source: str = field(default="rule")

    @property
    def dedup_key(self) -> tuple[str, int, str]:
        """Key used for deduplication across tiers."""
        return (self.file_path, self.line_number, self.category)
