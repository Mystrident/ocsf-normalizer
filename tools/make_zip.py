"""Build dist/ocsf-normalizer.zip containing the project (no venv, caches or old zips)."""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".venv", "venv", "__pycache__", ".pytest_cache", "dist", ".git"}
SKIP_SUFFIXES = {".pyc"}


def main() -> int:
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    target = dist / "ocsf-normalizer.zip"
    count = 0
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ROOT.rglob("*")):
            rel = path.relative_to(ROOT)
            if path.is_dir() or SKIP_DIRS & set(rel.parts) or path.suffix in SKIP_SUFFIXES:
                continue
            zf.write(path, Path("ocsf-normalizer") / rel)
            count += 1
    print(f"wrote {target} ({count} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
