# JSON report schema (version 1)

The root object includes:
- schema_version: integer, currently 1.
- limits: the effective positive-integer scanning budgets.
- counts: entries, files_seen, files_scanned, bytes_read; files_scanned counts successfully parsed and inspected Python files.
- truncated: boolean indicating a detected coverage limitation.
- findings: sorted by relative path, line, column, rule. Each includes path, line (one-based), column (one-based UTF-8 byte offset), rule, severity and message.
- skipped and errors: lists of objects with path and stable reason code; no exception traceback or source fragments.

Paths use forward slashes inside directory scans. An explicitly selected file uses its basename; the directory root is ".". Findings contain fixed descriptions, not source snippets. The CLI's --min-severity changes visible findings only. --fail-on selects the exit threshold independent of the visibility filter; never disables this finding-based threshold but not errors or truncation.

Consumers should check schema_version, truncated, errors and skipped before using findings for automation. Relative path names are untrusted data and should be displayed with appropriate output escaping.
