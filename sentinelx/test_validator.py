import ast
from pathlib import Path


SECURITY_KEYWORDS = {
    "auth",
    "authentication",
    "login",
    "logout",
    "password",
    "token",
    "session",
    "permission",
    "credential",
    "unauthorized",
    "forbidden",
    "access",
}


def validate_security_test(test_file_path: str) -> bool:

    path = Path(test_file_path)

    if not path.exists() or not path.is_file():
        return False

    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)

    except (OSError, UnicodeDecodeError, SyntaxError):
        return False

    for node in ast.walk(tree):

        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        if not node.name.startswith("test_"):
            continue

        function_source = ast.get_source_segment(source, node)

        if not function_source:
            continue

        function_text = function_source.lower()

        has_security_context = any(
            keyword in function_text
            for keyword in SECURITY_KEYWORDS
        )

        has_real_assertion = any(
            isinstance(child, ast.Assert)
            and not (
                isinstance(child.test, ast.Constant)
                and child.test.value is True
            )
            for child in ast.walk(node)
        ) or any(
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Attribute)
            and child.func.attr.startswith("assert")
            and child.func.attr != "assertTrue"
            for child in ast.walk(node)
        )

        if has_security_context and has_real_assertion:
            return True

    return False