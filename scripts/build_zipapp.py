"""Build a deterministic, standalone Python archive from this checkout."""
from __future__ import annotations

import argparse
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "trustcore_reverse_community"
MAX_PUBLIC_FILE_BYTES = 500_000
LAUNCHER = (
    "from trustcore_reverse_community.__main__ import main\n"
    "raise SystemExit(main())\n"
).encode("utf-8")


def read_public_file(path: Path) -> bytes:
    if not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("Safe package builds require no-follow file opening")
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ValueError("Refusing symlinked package source path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Package source must be a regular file")
        data = source.read(MAX_PUBLIC_FILE_BYTES + 1)
    if len(data) > MAX_PUBLIC_FILE_BYTES:
        raise ValueError("Package source exceeds 500 KB limit")
    if b"\x00" in data:
        raise ValueError("Package source contains NUL bytes")
    try:
        data.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("Package source must be UTF-8 text") from exc
    return data


def deterministic_zip(entries: dict[str, bytes]) -> bytes:
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as archive:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, data)
    return result.getvalue()


def archive_bytes() -> bytes:
    entries = {
        "__main__.py": LAUNCHER,
        "LICENSE": read_public_file(ROOT / "LICENSE"),
    }
    for name in ("__init__.py", "__main__.py", "scanner.py"):
        entries[f"trustcore_reverse_community/{name}"] = read_public_file(PACKAGE / name)
    return deterministic_zip(entries)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build an offline TrustCore review .pyz archive")
    parser.add_argument("--output", required=True, type=Path, help="New .pyz path; never overwrite")
    args = parser.parse_args()
    try:
        data = archive_bytes()
        with args.output.open("xb") as destination:
            destination.write(data)
    except (OSError, ValueError) as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        return 1
    print(f"Created {args.output} sha256={hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
