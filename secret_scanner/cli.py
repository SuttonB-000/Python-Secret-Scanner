"""Command-line interface for the secret scanner."""

import argparse
import logging
from pathlib import Path

from secret_scanner.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-scanner",
        description=(
            "Scan a file or recursively scan a directory for common patterns "
            "that may indicate hardcoded secrets."
        ),
    )
    parser.add_argument("path", type=Path, help="file or directory to scan")
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="show skipped files and debug details"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    logger = logging.getLogger(__name__)

    if not args.path.exists():
        logger.error("Path does not exist: %s", args.path)
        return 2
    if not args.path.is_file() and not args.path.is_dir():
        logger.error("Path is not a regular file or directory: %s", args.path)
        return 2

    finding_count = 0
    for finding in scan_path(args.path):
        finding_count += 1
        print(f"{finding.filename}:{finding.line_number}: {finding.matched_string}")

    if finding_count == 0:
        logger.info("No potential secrets found.")
    else:
        logger.info("Found %d potential secret(s).", finding_count)
    return 0
