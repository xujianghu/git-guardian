"""Tier 2: AST-based security analysis for Python files."""

import ast

from git_guardian.rules.types import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    Finding,
)


class SecurityVisitor(ast.NodeVisitor):
    """Walk a Python AST and detect security issues."""

    def __init__(self, source_lines: list[str]):
        self.findings: list[Finding] = []
        self.source_lines = source_lines
        self._in_function = False

    def _get_snippet(self, lineno: int) -> str:
        if 0 <= lineno - 1 < len(self.source_lines):
            return self.source_lines[lineno - 1].strip()[:120]
        return ""

    def visit_Call(self, node: ast.Call):
        self._check_sql_injection(node)
        self._check_command_injection(node)
        self._check_deserialization(node)
        self._check_open_redirect(node)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        self._check_hardcoded_config(node)
        self.generic_visit(node)

    def _check_sql_injection(self, node: ast.Call):
        """Detect SQL queries built with string formatting."""

        sql_funcs = {"execute", "executemany", "raw", "raw_query"}
        is_sql = False

        if isinstance(node.func, ast.Attribute):
            is_sql = node.func.attr in sql_funcs
        elif isinstance(node.func, ast.Name):
            is_sql = node.func.id in {"raw", "raw_query"}

        if not is_sql:
            return

        for arg in node.args:
            if isinstance(arg, (ast.BinOp, ast.JoinedStr)):
                self.findings.append(
                    Finding(
                        file_path="",
                        line_number=node.lineno,
                        severity=SEVERITY_CRITICAL,
                        category="sql_injection",
                        message="SQL query uses string formatting — susceptible to SQL injection. Use parameterized queries instead.",
                        snippet=self._get_snippet(node.lineno),
                    )
                )
                return
            if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
                if arg.func.attr == "format":
                    self.findings.append(
                        Finding(
                            file_path="",
                            line_number=node.lineno,
                            severity=SEVERITY_CRITICAL,
                            category="sql_injection",
                            message="SQL query uses .format() — susceptible to SQL injection. Use parameterized queries instead.",
                            snippet=self._get_snippet(node.lineno),
                        )
                    )
                    return

    def _check_command_injection(self, node: ast.Call):
        """Detect unsafe subprocess/shell calls."""

        if isinstance(node.func, ast.Attribute) and node.func.attr == "system":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                for arg in node.args:
                    if not isinstance(arg, ast.Constant):
                        self.findings.append(
                            Finding(
                                file_path="",
                                line_number=node.lineno,
                                severity=SEVERITY_CRITICAL,
                                category="command_injection",
                                message="os.system() with non-constant argument — possible command injection. Use subprocess.run() with a list of args.",
                                snippet=self._get_snippet(node.lineno),
                            )
                        )
                        return

        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "call",
            "run",
            "Popen",
        }:
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                for kw in node.keywords:
                    if kw.arg == "shell" and (
                        isinstance(kw.value, ast.Constant) and kw.value.value is True
                    ):
                        self.findings.append(
                            Finding(
                                file_path="",
                                line_number=node.lineno,
                                severity=SEVERITY_HIGH,
                                category="command_injection",
                                message="subprocess with shell=True — prefer passing args as a list.",
                                snippet=self._get_snippet(node.lineno),
                            )
                        )
                        return

    def _check_deserialization(self, node: ast.Call):
        """Detect unsafe deserialization."""

        unsafe_funcs = {"loads": "pickle", "load": "pickle"}
        if isinstance(node.func, ast.Attribute) and node.func.attr in unsafe_funcs:
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == unsafe_funcs[node.func.attr]
            ):
                self.findings.append(
                    Finding(
                        file_path="",
                        line_number=node.lineno,
                        severity=SEVERITY_HIGH,
                        category="insecure_deserialization",
                        message=f"Unsafe {node.func.value.id}.{node.func.attr}() — deserializing untrusted data enables arbitrary code execution.",
                        snippet=self._get_snippet(node.lineno),
                    )
                )

    def _check_open_redirect(self, node: ast.Call):
        """Detect potential open redirect in web frameworks."""

        redirect_names = {"redirect", "url_for", "HttpResponseRedirect"}
        if isinstance(node.func, ast.Name) and node.func.id in redirect_names:
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    self.findings.append(
                        Finding(
                            file_path="",
                            line_number=node.lineno,
                            severity=SEVERITY_MEDIUM,
                            category="open_redirect",
                            message=f"Possible open redirect: {node.func.id}() with dynamic argument '{arg.id}'. Validate redirect targets.",
                            snippet=self._get_snippet(node.lineno),
                        )
                    )

    def _check_hardcoded_config(self, node: ast.Assign):
        """Detect hardcoded configuration values."""

        config_names = {"SECRET_KEY", "PASSWORD", "API_KEY", "TOKEN", "DATABASE_URL"}
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.upper() in config_names:
                if isinstance(node.value, ast.Constant) and isinstance(
                    node.value.value, str
                ):
                    val = node.value.value
                    if len(val) > 3 and not val.startswith("${") and not val.startswith("{{"):
                        self.findings.append(
                            Finding(
                                file_path="",
                                line_number=node.lineno,
                                severity=SEVERITY_HIGH,
                                category="hardcoded_config",
                                message=f"Hardcoded {target.id} — move to environment variable or secret manager.",
                                snippet=self._get_snippet(node.lineno),
                            )
                        )


def scan_python_file(source: str) -> list[Finding]:
    """Run AST security analysis on Python source code."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    visitor = SecurityVisitor(source.split("\n"))
    visitor.visit(tree)

    for f in visitor.findings:
        f.file_path = ""  # caller fills this in

    return visitor.findings
