"""Print every translatable German text (one JSON [msgid, file] per line) of the web UI."""

import ast
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
ids: dict[str, str] = {}
for f in sorted((root / "web" / "templates").glob("*.html")):
    for m in re.finditer(r"""\b_\(\s*(["'])((?:(?!\1).)*)\1""", f.read_text(), re.S):
        ids.setdefault(m.group(2), f.name)
for f in sorted(root.rglob("*.py")):
    if f.name == "catalog_en.py":
        continue
    for node in ast.walk(ast.parse(f.read_text())):
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            if name in ("_", "gettext", "AliasError") or (name == "PGPError" and "gültig" in node.args[0].value):
                ids.setdefault(node.args[0].value, f.name)
sys.path.insert(0, str(root.parent))
from aliasd.services import SCOPE_PRESETS, USAGE_LABELS  # noqa: E402

for label, _scopes in SCOPE_PRESETS.values():
    ids.setdefault(label, "services.py")
for v in USAGE_LABELS.values():
    ids.setdefault(v, "services.py")
for k, v in ids.items():
    print(json.dumps([k, v], ensure_ascii=False))
