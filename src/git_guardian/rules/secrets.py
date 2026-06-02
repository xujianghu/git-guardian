"""Tier 1: Secret and credential leak detection via regex patterns."""

import re

from git_guardian.rules.types import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
)


# Each pattern: (name, regex, severity)
SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # AWS
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", SEVERITY_CRITICAL),
    (
        "AWS Secret Key",
        r"(?i)aws[_\s]?secret[_\s]?(?:key|access)?[=:]\s*['\"]([^'\"]+)['\"]",
        SEVERITY_CRITICAL,
    ),
    # GitHub
    ("GitHub Token", r"gh[pousr]_[A-Za-z0-9_]{36,}", SEVERITY_CRITICAL),
    (
        "GitHub PAT",
        r"github_pat_[A-Za-z0-9_]{22,}",
        SEVERITY_CRITICAL,
    ),
    # Google
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", SEVERITY_CRITICAL),
    # Slack
    ("Slack Token", r"xox[baprs]-[0-9A-Za-z\-_]{10,}", SEVERITY_HIGH),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+", SEVERITY_HIGH),
    # Private keys
    (
        "RSA Private Key",
        r"-----BEGIN RSA PRIVATE KEY-----",
        SEVERITY_CRITICAL,
    ),
    (
        "DSA Private Key",
        r"-----BEGIN DSA PRIVATE KEY-----",
        SEVERITY_CRITICAL,
    ),
    (
        "EC Private Key",
        r"-----BEGIN EC PRIVATE KEY-----",
        SEVERITY_CRITICAL,
    ),
    (
        "OpenSSH Private Key",
        r"-----BEGIN OPENSSH PRIVATE KEY-----",
        SEVERITY_CRITICAL,
    ),
    (
        "PGP Private Key",
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
        SEVERITY_CRITICAL,
    ),
    # Generic
    (
        "Generic Password in Variable",
        r"(?i)(?:password|passwd|pwd|secret)\s*[=:]\s*['\"]([^'\"]{4,})['\"]",
        SEVERITY_HIGH,
    ),
    (
        "Generic API Key Assignment",
        r"(?i)(?:api[_\s]?key|apikey|api[_\s]?token)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",
        SEVERITY_HIGH,
    ),
    # JWT
    (
        "JWT Token",
        r"eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}",
        SEVERITY_MEDIUM,
    ),
    # Database URLs
    (
        "Database Connection String",
        r"(?i)(?:mysql|postgres|postgresql|mongodb|redis)://[^:\s]+:[^@\s]+@",
        SEVERITY_CRITICAL,
    ),
    # OpenAI / API keys
    (
        "OpenAI API Key",
        r"sk-[A-Za-z0-9]{20,}",
        SEVERITY_CRITICAL,
    ),
    # Stripe
    ("Stripe Live Key", r"sk_live_[A-Za-z0-9]{24,}", SEVERITY_CRITICAL),
    ("Stripe Test Key", r"sk_test_[A-Za-z0-9]{24,}", SEVERITY_MEDIUM),
    # Heroku
    (
        "Heroku API Key",
        r"[Hh][Ee][Rr][Oo][Kk][Uu][_\s]?[Aa][Pp][Ii][_\s]?[Kk][Ee][Yy][=:]\s*['\"]([^'\"]+)['\"]",
        SEVERITY_HIGH,
    ),
    # Twilio
    (
        "Twilio Account SID",
        r"AC[a-z0-9]{32}",
        SEVERITY_HIGH,
    ),
    (
        "Twilio Auth Token",
        r"(?i)twilio[_\s]?(?:auth[_\s]?)?token[=:]\s*['\"]([^'\"]+)['\"]",
        SEVERITY_HIGH,
    ),
]


def scan_secrets(diff_text: str) -> list[Finding]:
    """Scan diff for leaked secrets and credentials."""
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

        for name, pattern, severity in SECRET_PATTERNS:
            for m in re.finditer(pattern, content):
                key = (file_path, line_number, name)
                if key in seen:
                    continue
                seen.add(key)

                matched = m.group(0)
                findings.append(
                    Finding(
                        file_path=file_path,
                        line_number=line_number,
                        severity=severity,
                        category="secret",
                        message=f"{name} detected: {_mask(matched)}",
                        snippet=content.strip()[:120],
                    )
                )

    return findings


def _mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]
