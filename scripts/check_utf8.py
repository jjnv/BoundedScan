from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".css", ".html", ".js", ".json", ".jsx", ".md", ".py", ".toml", ".yaml", ".yml"}
IGNORED_PARTS = {".git", ".venv", "__pycache__", "dist", "node_modules"}
SUSPICIOUS = ("\u00c3", "\u00c2", "\u00e2\u20ac", "\ufffd")


def main() -> int:
    failures: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        if any(part in IGNORED_PARTS for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            failures.append(f"{path.relative_to(ROOT)}: invalid UTF-8 ({exc})")
            continue
        if any(marker in text for marker in SUSPICIOUS):
            failures.append(f"{path.relative_to(ROOT)}: possible mojibake")
    if failures:
        print("\n".join(failures))
        return 1
    print("UTF-8 and mojibake checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
