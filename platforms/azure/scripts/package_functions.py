#!/usr/bin/env python3
"""Bundle each isolated Azure Function App with ``shared/`` into a deployment zip.

Each zip contains the Function App's own directory contents at the archive root
(``function_app.py``, ``host.json``, ``requirements.txt``), its own handler package
(``func_<name>/``), and ``shared/`` — never bundling another tool's handlers.
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FUNCTIONS_ROOT = REPO_ROOT / "backend" / "functions"
SHARED_DIR = FUNCTIONS_ROOT / "shared"
APPS = ("func_claims", "func_benefits", "func_appeals")


def _iter_py_files(directory: Path) -> list[Path]:
    return sorted(
        p
        for p in directory.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    )


def build_zip(app_dir_name: str, out_dir: Path) -> Path:
    app_dir = FUNCTIONS_ROOT / app_dir_name
    if not app_dir.is_dir():
        raise FileNotFoundError(f"Function app directory not found: {app_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"{app_dir_name}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root_file in ("function_app.py", "host.json", "requirements.txt"):
            zf.write(app_dir / root_file, arcname=root_file)
        for path in _iter_py_files(app_dir):
            if path.name in ("function_app.py", "host.json", "requirements.txt"):
                continue
            zf.write(path, arcname=f"{app_dir_name}/{path.relative_to(app_dir)}")
        for path in _iter_py_files(SHARED_DIR):
            zf.write(path, arcname=f"shared/{path.relative_to(SHARED_DIR)}")
    return zip_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build deployment zips for all 3 Function Apps.")
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "dist")
    args = parser.parse_args()
    for app in APPS:
        zip_path = build_zip(app, args.out_dir)
        print(f"Built {zip_path}")


if __name__ == "__main__":
    main()
