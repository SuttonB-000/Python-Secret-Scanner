# What Is This?

Secret Scanner is a Python-based command-line tool that scans files and directories for patterns indicating exposed secrets. I built it as a course project, but it can also be used to check other projects.

# Demo

[Watch the screen recording](<Secret Scanner ScreenCap.mov>).

# Overcoming Difficulties

After building recursive file and directory scanning, I focused on making the findings readable and useful. The first output was difficult to review. I added concise labels and locations with the filename and line number. Matches remain full and unredacted so they can be inspected.

I initially displayed findings in a table. To size its columns, the program had to keep all findings in memory until the scan finished. It now prints each finding on its own line as it is discovered, avoiding that buffer. The trade-off is that printing happens during the scan and contributes to elapsed time.

For testing, I used a Python project I had built. The scan included files ending in `.py`, `.txt`, and `.md`, avoiding unrelated file types. The initial run took about 14.5 seconds on 3,487 files containing 1,046,294 lines.

The regex catalog in `secret_scanner/patterns.json` is based on work by GitHub user [odomojuli](https://github.com/odomojuli).

I then added a prefix filter. For patterns with a safely identified literal prefix, the scanner skips that pattern's regex on lines that do not contain the prefix. For example, a line without `AKIA` cannot match the AWS access-key-ID pattern that starts with `AKIA`. The line is still checked against other patterns, and patterns without a reliable prefix are checked on every line. The optimized scan found the same number of potential secrets across the same files and lines. The recorded timings decreased from 14.63 to 5.29 seconds, about a 63.8% reduction.

In a later run, printing findings one per line took about 0.10 seconds longer. This was a single observation, not a controlled comparison; actual timing depends on the scan target and output.
