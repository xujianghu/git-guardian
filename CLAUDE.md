# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Test

```bash
pip install -e .          # editable install
git-guardian check        # run against current repo's unstaged diff
git-guardian check --json # machine-readable output
git-guardian check --no-llm  # skip LLM, rule-based checks only
pytest                    # run all tests
```

No linter or type checker is configured yet.

## Architecture

This is a **3-tier security analysis pipeline** for Git diffs. Each tier produces `Finding` objects (file_path, line_number, severity, category, message, snippet) that are merged, deduplicated, and ranked by the orchestrator.

```
git diff → [Tier 1: regex rules] → [Tier 2: Python AST] → [Tier 3: LLM Agent] → report
```

- **Tier 1** (`rules/secrets.py`, `rules/patterns.py`): Deterministic regex scans against the unified diff. Detects leaked credentials (20+ provider patterns) and dangerous function calls. Runs in <100ms.
- **Tier 2** (`rules/ast_checker.py`): Parses changed `.py` files with `ast.NodeVisitor`. Detects SQL injection (string-formatted queries), command injection (`os.system` with non-constants, `shell=True`), unsafe deserialization, hardcoded configs, and open redirects.
- **Tier 3** (`agent.py`): LLM-powered agent with a tool-calling loop. The model receives the diff plus Tier 1/2 findings and can call tools (`read_file`, `get_diff_context`, `git_log`) to gather more context before producing structured findings.

### Key cross-cutting concerns

- **Finding dataclass is duplicated** across `secrets.py`, `patterns.py`, and `ast_checker.py`. These should be consolidated into a shared `types.py` or the `__init__.py` of the rules package.
- **Unified diff line-number parsing** is duplicated in `secrets.py` and `patterns.py` — the same `+++ b/` / `@@` / `+`/`-` state machine appears in both `scan_secrets()` and `scan_patterns()`. A shared diff parser that yields `(file_path, line_number, added_line_text)` tuples would eliminate this.
- **Git operations** (`git_ops.py`) uses `subprocess.run` to call git commands. All repo-relative paths resolve via `get_repo_root()` which calls `git rev-parse --show-toplevel`.

### Pending modules

`cli.py` imports `Orchestrator` and `ReportFormatter` — these do not exist yet and are the next pieces to build:

- `orchestrator.py` — wires the 3 tiers together, handles dedup/merge/sort
- `report.py` — Rich-based colored terminal output and JSON output
- `llm/client.py` — OpenAI-compatible API wrapper with tool calling
- `llm/tools.py` — tool function definitions (read_file, get_diff_context, git_log) and their JSON schemas
- `agent.py` — the core tool-calling loop (send → check for tool_calls → execute → append → repeat, max 5 rounds)
