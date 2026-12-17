"""File traversal and line-by-line secret pattern scanning."""

from dataclasses import dataclass
import logging
import os
from pathlib import Path
from collections.abc import Iterator

from secret_scanner.patterns import PATTERNS


logger = logging.getLogger(__name__)
SUPPORTED_SUFFIXES = {".py", ".md", ".txt"}


@dataclass
class ScanStats:
    """Counts of files and lines successfully read during a scan."""

    files_scanned: int = 0
    lines_scanned: int = 0


@dataclass(frozen=True)
class Finding:
    """A matched secret indicator and its source location."""

    filename: Path
    line_number: int
    matched_string: str
    pattern_name: str


def _on_walk_error(error: OSError) -> None:
    logger.warning("Could not access directory during scan: %s", error)


def _candidate_files(input_path: Path) -> Iterator[Path]:
    """Yield supported files from a file or recursively from a directory."""

    if input_path.is_file():
        if input_path.suffix.lower() in SUPPORTED_SUFFIXES:
            yield input_path
        else:
            logger.info("Skipping unsupported file type: %s", input_path)
        return

    if input_path.is_dir():
        for root, _, filenames in os.walk(input_path, onerror=_on_walk_error):
            for filename in filenames:
                candidate = Path(root) / filename
                if candidate.suffix.lower() in SUPPORTED_SUFFIXES:
                    yield candidate
                else:
                    logger.debug("Skipping unsupported file type: %s", candidate)


def _scan_file(filename: Path, stats: ScanStats | None = None) -> Iterator[Finding]:
    try:
        with filename.open("r", encoding="utf-8", errors="replace") as source:
            if stats is not None:
                stats.files_scanned += 1
            for line_number, line in enumerate(source, start=1):
                if stats is not None:
                    stats.lines_scanned += 1
                casefolded_line: str | None = None
                for pattern in PATTERNS:
                    if pattern.required_prefix is not None:
                        if pattern.prefix_case_insensitive:
                            if casefolded_line is None:
                                casefolded_line = line.casefold()
                            prefix_found = pattern.required_prefix.casefold() in casefolded_line
                        else:
                            prefix_found = pattern.required_prefix in line
                        if not prefix_found:
                            continue
                    for match in pattern.regex.finditer(line):
                        yield Finding(
                            filename=filename,
                            line_number=line_number,
                            matched_string=match.group(0),
                            pattern_name=pattern.name,
                        )
    except OSError as error:
        logger.warning("Could not read file %s: %s", filename, error)


def scan_path(input_path: Path, stats: ScanStats | None = None) -> Iterator[Finding]:
    """Scan supported files under ``input_path`` and yield findings."""

    for filename in _candidate_files(input_path):
        yield from _scan_file(filename, stats)
