"""Tool function definitions and JSON schemas for the Tier 3 LLM agent.

The agent can call three tools to gather additional context before producing
its findings: read_file, get_diff_context, and git_log.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from git_guardian.git_ops import get_diff_context, get_file_history, read_file

# ---------------------------------------------------------------------------
# JSON Schema definitions (OpenAI function-calling format)
# ---------------------------------------------------------------------------

TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "Read the full contents of a file in the repository. "
                "Use this to understand the broader context around a changed region."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to the file relative to the repository root.",
                    },
                },
                "required": ["file_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_diff_context",
            "description": (
                "Get surrounding context lines around a specific region in a file. "
                "Use this to see what code wraps a suspicious line."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to the file relative to the repository root.",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "Starting line number (1-indexed) of the region.",
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "Ending line number (1-indexed) of the region.",
                    },
                    "context_lines": {
                        "type": "integer",
                        "description": "Number of surrounding context lines to include (default: 10).",
                    },
                },
                "required": ["file_path", "start_line", "end_line"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "git_log",
            "description": (
                "Get recent commit history for a file. "
                "Use this to understand how the file has evolved and whether "
                "a change is introducing new risk or modifying existing security code."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to the file relative to the repository root.",
                    },
                    "count": {
                        "type": "integer",
                        "description": "Number of recent commits to retrieve (default: 5).",
                    },
                },
                "required": ["file_path"],
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Tool execution
# ---------------------------------------------------------------------------


def execute_tool(name: str, arguments: dict[str, Any], repo_root: Path) -> str:
    """Execute a named tool with the given arguments and return the result string."""
    if name == "read_file":
        return _read_file(arguments, repo_root)
    if name == "get_diff_context":
        return _diff_context(arguments, repo_root)
    if name == "git_log":
        return _git_log(arguments, repo_root)
    return f"Unknown tool: {name}"


def _read_file(args: dict[str, Any], repo_root: Path) -> str:
    file_path = args.get("file_path", "")
    if not file_path:
        return "Error: file_path is required."
    try:
        return read_file(file_path, cwd=repo_root)
    except Exception as exc:
        return f"Error reading {file_path}: {exc}"


def _diff_context(args: dict[str, Any], repo_root: Path) -> str:
    file_path = args.get("file_path", "")
    start_line = args.get("start_line", 1)
    end_line = args.get("end_line", start_line)
    context_lines = args.get("context_lines", 10)
    if not file_path:
        return "Error: file_path is required."
    try:
        return get_diff_context(
            file_path,
            start_line=int(start_line),
            end_line=int(end_line),
            context_lines=int(context_lines),
        )
    except Exception as exc:
        return f"Error getting context for {file_path}: {exc}"


def _git_log(args: dict[str, Any], repo_root: Path) -> str:
    file_path = args.get("file_path", "")
    count = args.get("count", 5)
    if not file_path:
        return "Error: file_path is required."
    try:
        return get_file_history(file_path, count=int(count))
    except Exception as exc:
        return f"Error getting history for {file_path}: {exc}"
