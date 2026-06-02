"""Tier 1: Dangerous code pattern detection via regex."""

import re

from git_guardian.rules.types import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
)


DANGEROUS_PATTERNS: list[tuple[str, str, str]] = [
    (
        "eval() with dynamic input",
        r"eval\s*\([^)]*\)",
        "critical",
    ),
    (
        "exec() with dynamic input",
        r"exec\s*\([^)]*\)",
        "critical",
    ),
    (
        "os.system() call",
        r"os\.system\s*\([^)]*\)",
        "high",
    ),
    (
        "subprocess with shell=True",
        r"subprocess\.[a-z_]+\s*\([^)]*shell\s*=\s*True",
        "high",
    ),
    (
        "pickle.loads() on untrusted data",
        r"pickle\.(?:load|loads)\s*\([^)]*\)",
        "high",
    ),
    (
        "Hardcoded debug=True",
        r"(?i)debug\s*=\s*True",
        "low",
    ),
    (
        "assert with side effects",
        r"assert\s+(?!.*==)(?!.*!=)(?!.*is\s)(?!.*in\s)(?!.*not\s)(?!.*<)(?!.*>).*\(.*\)",
        "medium",
    ),
    (
        "yaml.load() unsafe",
        r"yaml\.load\s*\([^)]*\)",
        "high",
    ),
    (
        "XML parsing without defusedxml",
        r"xml\.(?:etree\.ElementTree|dom\.minidom|sax)\.parse\s*\([^)]*\)",
        "medium",
    ),
    (
        "Hardcoded host binding",
        r"(?:host|HOST)\s*[=:]\s*['\"]0\.0\.0\.0['\"]",
        "medium",
    ),
    (
        "Temporary file race condition",
        r"os\.tmpnam\s*\(|tempfile\.mktemp\s*\(",
        "medium",
    ),
    (
        "Weak hash algorithm",
        r"hashlib\.(?:md5|sha1)\s*\(|(?:MD5|SHA1)",
        "medium",
    ),
    (
        "HTTP instead of HTTPS",
        r"(?i)['\"]http://(?!localhost|127\.0\.0\.1)[^'\"]+['\"]",
        "low",
    ),
]


def scan_patterns(diff_text: str) -> list[Finding]:
    """Scan diff for dangerous code patterns."""
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    lines = diff_text.split("\n")
    file_path = ""
    line_number = 0

    for line in lines:
        if line.startswith("+++ b/"):
            file_path = line[6:]
            continue
        if line.startswith("@@"):
            match = re.search(r"\+(\d+)", line)
            if match:
                line_number = int(match.group(1)) - 1
            continue
        if line.startswith("+"):
            line_number += 1
        elif line.startswith("-"):
            continue
        else:
            if not line.startswith("diff --git"):
                line_number += 1
            continue

        content = line[1:] if line.startswith("+") else line

        for name, pattern, severity in DANGEROUS_PATTERNS:
            for m in re.finditer(pattern, content):
                key = (file_path, line_number, name)
                if key in seen:
                    continue
                seen.add(key)

                findings.append(
                    Finding(
                        file_path=file_path,
                        line_number=line_number,
                        severity=severity,
                        category="dangerous_pattern",
                        message=f"{name}: {m.group(0)[:80]}",
                        snippet=content.strip()[:120],
                    )
                )

    return findings


LARGE_FILE_THRESHOLD_KB = 500


def scan_large_files(diff_text: str) -> list[Finding]:
    """Detect large files being added (potential binary/bundle leaks)."""
    findings: list[Finding] = []
    lines = diff_text.split("\n")
    file_path = ""

    for line in lines:
        if line.startswith("+++ b/"):
            file_path = line[6:]
            continue
        if line.startswith("+") and file_path:
            if line.startswith("+++ "):
                continue
            content = line[1:]
            size_bytes = len(content.encode("utf-8"))
            size_kb = size_bytes / 1024
            if size_kb > LARGE_FILE_THRESHOLD_KB:
                findings.append(
                    Finding(
                        file_path=file_path,
                        line_number=0,
                        severity="medium",
                        category="large_file",
                        message=f"Large addition ({size_kb:.0f} KB) — verify this is not a binary or data file",
                        snippet=content[:120],
                    )
                )

    return findings
