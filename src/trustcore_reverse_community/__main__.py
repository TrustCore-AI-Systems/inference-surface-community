"""CLI: PYTHONPATH=src python3 -m trustcore_reverse_community examples/sample.md."""
from __future__ import annotations
import argparse
import os
import sys
from pathlib import Path
from . import __version__
from .scanner import scan_file, to_json, to_text


class ReviewArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: invalid arguments; use --help\n")


def main() -> int:
    parser = ReviewArgumentParser(prog="trustcore-review", description="Offline document disclosure and optional architecture-cue review — no upload")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("document", type=Path, help="UTF-8 Markdown or text document")
    parser.add_argument("--output", type=Path, help="Optional report destination, never overwrite")
    parser.add_argument("--format", choices=("json", "text"), default="json", help="Report format (default: json)")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit code 2 if HIGH finding found")
    parser.add_argument("--fail-on-findings", action="store_true", help="Exit code 2 if any finding needs review")
    parser.add_argument("--architecture-cues", action="store_true", help="Include broad architecture review cues; not a risk score")
    args = parser.parse_args()
    try:
        report = scan_file(args.document, include_cues=args.architecture_cues)
        rendered = to_text(report) if args.format == "text" else to_json(report)
        if args.output:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(rendered)
            print("Report created.")
        else:
            print(rendered, end="")
    except OSError as exc:
        print(f"Review failed: {exc.strerror or 'filesystem operation failed'}", file=sys.stderr)
        return 1
    except UnicodeError:
        print("Review failed: text encoding error", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Review failed: {exc}", file=sys.stderr)
        return 1
    needs_review = (args.fail_on_findings and report["summary"]["count"] > 0) or (
        args.fail_on_high and report["summary"]["highest_severity"] == "HIGH"
    )
    return 2 if needs_review else 0


if __name__ == "__main__":
    raise SystemExit(main())
