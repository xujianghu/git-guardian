"""Git operations: diff extraction, file reading, change detection."""

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class DiffHunk:
    """A single hunk within a file diff."""

    file_path: str
    start_line: int
    content: str


def run_git(args: list[str], cwd: Path | None = None) -> str:
    """Run a git command and return its stdout."""
    result = subprocess.run(
        ["git"] + args,
        capture_output=True,
        text=True,
        cwd=cwd,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def get_repo_root() -> Path:
    """Return the root directory of the current git repository."""
    output = run_git(["rev-parse", "--show-toplevel"])
    return Path(output.strip())


def get_diff(staged: bool = False) -> str:
    """Get the full diff of current changes."""
    args = ["diff"]
    if staged:
        args.append("--staged")
    return run_git(args)


def get_changed_files(staged: bool = False) -> list[str]:
    """Get list of changed file paths."""
    args = ["diff", "--name-only"]
    if staged:
        args.append("--staged")
    output = run_git(args)
    return [f for f in output.strip().split("\n") if f]


def read_file(file_path: str, cwd: Path | None = None) -> str:
    """Read the current content of a file in the repository."""
    repo_root = cwd or get_repo_root()
    full_path = repo_root / file_path
    try:
        return full_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return f"[Unable to read {file_path}]"


def get_diff_context(
    file_path: str,
    start_line: int,
    end_line: int,
    context_lines: int = 10,
) -> str:
    """Get surrounding context lines for a specific diff region."""
    content = read_file(file_path)
    lines = content.split("\n")
    ctx_start = max(0, start_line - context_lines)
    ctx_end = min(len(lines), end_line + context_lines)
    result = []
    for i in range(ctx_start, ctx_end):
        marker = ">" if start_line <= i < end_line else " "
        result.append(f"{marker} {i + 1:4d} | {lines[i]}")
    return "\n".join(result)


def get_file_history(file_path: str, count: int = 5) -> str:
    """Get recent commit history for a file."""
    output = run_git(["log", f"-{count}", "--oneline", "--", file_path])
    return output.strip() or "(no history)"
