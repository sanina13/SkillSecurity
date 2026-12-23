"""Print functions longer than 40 lines."""
import ast
import sys
from pathlib import Path

for path in Path(sys.argv[1]).rglob("*.py"):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = node.end_lineno - node.lineno + 1
            if length > 40:
                print(f"{path}:{node.lineno} {node.name} {length} lines")
