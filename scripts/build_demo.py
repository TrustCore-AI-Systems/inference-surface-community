"""Build a self-contained offline browser demo from the public CLI cue definitions."""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from trustcore_reverse_community.scanner import CUE_RULES

def safe_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")

def build():
    template = (ROOT / "demo/template.html").read_text(encoding="utf-8")
    rules = [{"id": r.id, "pattern": r.pattern.pattern, "reason": r.explanation} for r in CUE_RULES]
    examples = {
        "before": (ROOT / "examples/architecture-draft.md").read_text(encoding="utf-8"),
        "after": (ROOT / "examples/architecture-after.md").read_text(encoding="utf-8"),
    }
    assert template.count("__RULES_JSON__") == template.count("__EXAMPLES_JSON__") == 1
    return template.replace("__RULES_JSON__", safe_json(rules)).replace("__EXAMPLES_JSON__", safe_json(examples))

if __name__ == "__main__":
    target = ROOT / "demo/index.html"
    expected = build()
    if sys.argv[1:] == ["--check"]:
        if not target.is_file() or target.read_text(encoding="utf-8") != expected:
            sys.exit("Demo output is missing or stale")
        print("Demo output reproducible: PASS")
    elif not sys.argv[1:]:
        target.write_text(expected, encoding="utf-8")
        print("Built demo/index.html")
    else:
        sys.exit("Usage: build_demo.py [--check]")
