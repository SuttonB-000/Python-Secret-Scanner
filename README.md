# Secret Scanner

Secret Scanner is a Python command-line tool that looks for common patterns that may indicate hardcoded credentials in source and text files. It accepts a single file or a directory. Directory scans are recursive.

## Requirements

- Python 3.10 or newer
- No runtime third-party dependencies

## Usage

From the project directory, scan a file:

```bash
python -m secret_scanner path/to/file.py
```

Scan a directory and all of its nested directories:

```bash
python -m secret_scanner path/to/project
```

Install the command locally, then run it by name:

```bash
python -m pip install -e .
secret-scanner path/to/project
```

Add `--verbose` (or `-v`) to see skipped file types and additional logging:

```bash
python -m secret_scanner --verbose path/to/project
```

Only files ending in `.py`, `.md`, or `.txt` are scanned. Other file types are skipped. Findings are printed to standard output as `filename:line: matched text`.

## Detection logic

The scanner applies regular expressions to each line. Its initial pattern set looks for:

- Values assigned to names such as `api_key`, `password`, `secret`, or `token`
- AWS access key IDs beginning with `AKIA` or `ASIA`
- Common GitHub token formats
- PEM private key headers such as `-----BEGIN PRIVATE KEY-----`

Regex patterns are maintained in `secret_scanner/patterns.json` so they can be reviewed and extended. The catalog's identifier and encoding-only entries are excluded, as are known publishable client-side keys that are not secrets. A match is only an indicator: this scanner can report false positives and cannot identify every possible secret format. A private key match currently identifies the PEM header line rather than collecting the full multi-line key.

### Pattern catalog attribution

The pattern catalog was sourced from GitHub user [odomojulio](https://github.com/odomojulio).

## Findings and sensitive data

Each finding includes the filename, one-based line number, and the full matched string. Findings are intentionally unredacted. Treat terminal output and any saved report as sensitive, and do not share it unnecessarily.

The scanner logs unreadable files and continues with other files where possible. An invalid input path exits with status `2`; a completed scan exits with status `0`, whether or not it found matches.
