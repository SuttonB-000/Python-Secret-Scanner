"""Command-line interface for the secret scanner."""

import argparse
import logging
from pathlib import Path
from time import perf_counter

from secret_scanner.scanner import ScanStats, scan_path


_SHORT_LABELS = {
    "Secret access key (keyword-gated)": "AWS secret key",
    "Access key ID": "AWS access key ID",
}


def _short_label(pattern_name: str) -> str:
    """Return a concise label for a detected pattern."""

    if pattern_name in _SHORT_LABELS:
        return _SHORT_LABELS[pattern_name]
    return pattern_name.split(" (", maxsplit=1)[0]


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

    stats = ScanStats()
    scan_started = perf_counter()
    finding_count = 0
    for finding_count, finding in enumerate(scan_path(args.path, stats), start=1):
        label = _short_label(finding.pattern_name)
        description = f"{label} --> {finding.matched_string}"
        location = f"{finding.filename.name}:{finding.line_number}"
        print(f"{finding_count}. {description} ({location})")
    scan_duration = perf_counter() - scan_started

    if finding_count == 0:
        logger.info("No potential secrets found.")
    else:
        logger.info("Found %d potential secret(s).", finding_count)
    print(
        f"Scan complete: {stats.files_scanned} files scanned, "
        f"{stats.lines_scanned} lines scanned in {scan_duration:.2f} seconds."
    )
    return 0
