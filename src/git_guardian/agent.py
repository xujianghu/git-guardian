"""Tier 3: LLM-powered security agent with tool-calling loop.

The agent receives the git diff plus Tier 1/2 findings and can call tools
(read_file, get_diff_context, git_log) to gather additional context before
producing structured security findings.

Architecture:
    send message → check response for tool_calls
    → if tool_calls: execute → append result → repeat (max 5 rounds)
    → if no tool_calls: parse findings from final response
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from git_guardian.git_ops import get_repo_root
from git_guardian.llm.client import LLMClient
from git_guardian.llm.tools import TOOLS, execute_tool
from git_guardian.rules.types import Finding

logger = logging.getLogger(__name__)

MAX_TOOL_ROUNDS = 5

SYSTEM_PROMPT = """\
You are a senior application security engineer performing a code review on a git diff.
Your job is to find security vulnerabilities that automated tools (regex and AST)
may have missed.

## Your Capabilities
You have access to these tools to gather context:
- **read_file**: Read the full contents of any file in the repository.
- **get_diff_context**: Get surrounding lines around a specific region in a file.
- **git_log**: Get recent commit history for a file.

## What To Look For
Focus on vulnerabilities that require semantic understanding:

1. **Authorization & Access Control**: Missing permission checks, privilege escalation
   paths, improperly gated endpoints or functions.
2. **Authentication Weaknesses**: Weak password policies, missing MFA, session fixation,
   insecure token handling, timing attacks on auth checks.
3. **Data Exposure**: Logging sensitive data, exposing internal details in error messages,
   returning too much data in API responses.
4. **Race Conditions**: TOCTOU issues, non-atomic multi-step operations on shared state.
5. **Cryptographic Weaknesses**: Using weak ciphers, non-constant-time comparisons,
   hardcoded salts/IVs, predictable random seeds (e.g. `random` instead of `secrets`).
6. **Business Logic Flaws**: Missing rate limiting, abusable workflows, improper
   validation of business constraints.
7. **Insecure Defaults / Misconfigurations**: Debug mode enabled, permissive CORS,
   missing security headers, unsafe cookie attributes.
8. **Supply Chain / Dependency Risks**: Adding new dependencies that are known-vulnerable
   or unmaintained (check changes to package manifests).

## Guidelines
- Only report findings that are **genuinely likely to be security issues**.
- Use tools to verify context before reporting — a line that looks suspicious in the
  diff may be harmless when you see the surrounding code.
- Prioritize **critical** and **high** severity issues. Use **medium** for real but
  harder-to-exploit issues. Avoid noise.
- Do NOT repeat findings already reported by Tier 1/2 (shown below as "Prior Findings").
  Only report NEW issues the automated tools could not catch.
- Be specific: mention exact file paths, line numbers, and explain the exploit scenario.

## Output Format
When you are done gathering context, output your findings as a JSON array. If you
found no new issues, output an empty array [].

Each finding object must have these fields:
- **file_path** (string): Path relative to repository root.
- **line_number** (integer): The line number of the issue (1-indexed).
- **severity** (string): One of "critical", "high", "medium", "low".
- **category** (string): A short category slug, e.g. "auth_bypass", "data_exposure",
  "race_condition", "weak_crypto", "business_logic", "misconfiguration".
- **message** (string): Clear description of the vulnerability and its impact.
- **snippet** (string): The relevant line(s) of code (max 120 characters).

Output ONLY the JSON array when finished, with no additional text."""


def _build_user_prompt(diff_text: str, prior_findings: list[Finding]) -> str:
    """Build the user message with the diff and any prior Tier 1/2 findings."""
    parts: list[str] = []

    # Truncate diff if extremely large (model context limits)
    diff_lines = diff_text.split("\n")
    if len(diff_lines) > 3000:
        diff_text = "\n".join(diff_lines[:3000])
        parts.append(
            f"## Git Diff (truncated to first 3000 of {len(diff_lines)} lines)\n\n"
            f"```diff\n{diff_text}\n```"
        )
    else:
        parts.append(f"## Git Diff\n\n```diff\n{diff_text}\n```")

    if prior_findings:
        lines = ["## Prior Findings (from Tier 1/2 — do NOT repeat these)\n"]
        for f in prior_findings:
            lines.append(
                f"- [{f.severity.upper()}] {f.file_path}:{f.line_number} "
                f"({f.category}): {f.message}"
            )
        parts.append("\n".join(lines))
    else:
        parts.append(
            "## Prior Findings\n\n(No prior findings from automated checks.)"
        )

    parts.append(
        "\n\nAnalyze the diff above. Use tools to gather more context if needed, "
        "then output your findings as a JSON array."
    )
    return "\n\n".join(parts)


def _parse_findings(content: str | None) -> list[Finding]:
    """Extract Finding objects from the LLM's final JSON response."""
    if not content:
        return []

    text = content.strip()

    # Try to extract JSON array from the response (may have markdown fences)
    if "```" in text:
        parts = text.split("```")
        for i, part in enumerate(parts):
            if i % 2 == 1:  # inside code fence
                candidate = part.strip()
                if candidate.startswith("json"):
                    candidate = candidate[4:].strip()
                if candidate.startswith("["):
                    text = candidate
                    break

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Try finding a JSON array anywhere in the text
        start = text.find("[")
        end = text.rfind("]")
        if start != -1 and end > start:
            try:
                data = json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                logger.info("Failed to parse LLM response as JSON: %s", text[:200])
                return []
        else:
            logger.info("No JSON array found in LLM response: %s", text[:200])
            return []

    if not isinstance(data, list):
        return []

    findings: list[Finding] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            findings.append(
                Finding(
                    file_path=str(item.get("file_path", "")),
                    line_number=int(item.get("line_number", 0)),
                    severity=str(item.get("severity", "medium")),
                    category=str(item.get("category", "llm_detected")),
                    message=str(item.get("message", "")),
                    snippet=str(item.get("snippet", ""))[:120],
                    source="llm",
                )
            )
        except (TypeError, ValueError) as exc:
            logger.warning("Skipping malformed finding from LLM: %s — %s", item, exc)
            continue

    return findings


class SecurityAgent:
    """Tier 3 LLM agent that performs deep security analysis on a git diff.

    Uses a tool-calling loop to gather context before producing findings.
    """

    def __init__(
        self,
        client: LLMClient | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self.client = client or LLMClient()
        self.repo_root = repo_root or get_repo_root()

    def analyze(
        self, diff_text: str, prior_findings: list[Finding] | None = None
    ) -> list[Finding]:
        """Run the LLM agent against a diff, returning new findings.

        Args:
            diff_text: The full unified diff text to analyze.
            prior_findings: Findings already reported by Tier 1/2 (not repeated).

        Returns:
            New security findings detected by the LLM.
        """
        prior = prior_findings or []

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _build_user_prompt(diff_text, prior)},
        ]

        for round_idx in range(MAX_TOOL_ROUNDS):
            try:
                response_msg = self.client.chat(messages=messages, tools=TOOLS)
            except Exception as exc:
                logger.error("LLM request failed in round %d: %s", round_idx + 1, exc)
                return []

            # Convert to dict for message history
            msg_dict: dict[str, Any] = {"role": response_msg.role}
            if response_msg.content:
                msg_dict["content"] = response_msg.content

            tool_calls = getattr(response_msg, "tool_calls", None)

            if tool_calls:
                msg_dict["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ]
                messages.append(msg_dict)

                # Execute each tool and append results
                for tc in tool_calls:
                    try:
                        args = json.loads(tc.function.arguments)
                    except json.JSONDecodeError:
                        args = {}
                    result = execute_tool(tc.function.name, args, self.repo_root)
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": result,
                    })
            else:
                # No tool calls — this is the final response
                return _parse_findings(response_msg.content)

        # Exhausted rounds without final answer — try to parse whatever we have
        logger.warning(
            "Agent reached max tool rounds (%d) without final answer.", MAX_TOOL_ROUNDS
        )
        return []
