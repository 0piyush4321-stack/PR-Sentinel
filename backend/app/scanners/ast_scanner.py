from __future__ import annotations

import ast
from typing import Any

SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ")


def _looks_like_sql(text: str) -> bool:
    lowered = text.strip().lower()
    return any(kw in lowered for kw in SQL_KEYWORDS)


def _is_dynamic_sql_node(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        joined = "".join(
            part.value for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        return _looks_like_sql(joined) or "from " in joined.lower() or "where " in joined.lower()
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return _looks_like_sql(node.left.value)
    return False


def scan_python_ast(source_code: str, file_path: str = "<unknown>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError:
        return findings

    lines = source_code.splitlines()

    def snippet_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:200]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            # eval() / exec()
            if func_name in {"eval", "exec"}:
                findings.append({
                    "file": file_path,
                    "line": node.lineno,
                    "type": "CODE_EXEC",
                    "rule": f"AST_{func_name.upper()}",
                    "severity": "HIGH",
                    "snippet": snippet_at(node.lineno),
                    "metadata": {"func": func_name},
                })

            # os.system / subprocess shell=True
            if func_name == "system":
                findings.append({
                    "file": file_path,
                    "line": node.lineno,
                    "type": "SHELL_INJECTION",
                    "rule": "AST_OS_SYSTEM",
                    "severity": "HIGH",
                    "snippet": snippet_at(node.lineno),
                    "metadata": {},
                })

            if func_name in {"run", "Popen", "call", "check_output"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append({
                            "file": file_path,
                            "line": node.lineno,
                            "type": "SHELL_INJECTION",
                            "rule": "AST_SUBPROCESS_SHELL_TRUE",
                            "severity": "HIGH",
                            "snippet": snippet_at(node.lineno),
                            "metadata": {"func": func_name},
                        })

            # Dynamic SQL passed to execute/executemany
            if func_name in {"execute", "executemany"} and node.args:
                if _is_dynamic_sql_node(node.args[0]):
                    findings.append({
                        "file": file_path,
                        "line": node.lineno,
                        "type": "SQLI",
                        "rule": "AST_DYNAMIC_SQL",
                        "severity": "CRITICAL",
                        "snippet": snippet_at(node.lineno),
                        "metadata": {},
                    })

    return findings
