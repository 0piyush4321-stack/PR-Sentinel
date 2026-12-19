from backend.app.scanners.ast_scanner import scan_python_ast
from backend.app.scanners.secrets import scan_secrets


def test_secret_detection():
    code = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
    findings = scan_secrets(code, "config.py")
    assert any(f["rule"] == "AWS_ACCESS_KEY" for f in findings)


def test_ast_sqli_and_eval():
    code = (
        "def run(user_id, expr):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id={user_id}')\n"
        "    return eval(expr)\n"
    )
    findings = scan_python_ast(code, "db.py")
    rules = {f["rule"] for f in findings}
    assert "AST_DYNAMIC_SQL" in rules
    assert "AST_EVAL" in rules
