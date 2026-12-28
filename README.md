# PyReview — offline Python review

**v0.1.0 | MIT | Python 3.10+ (tested on 3.12)**

PyReview is a compact, explainable static review utility for Python developers. It parses local source into abstract syntax trees and reports a small set of common reliability and security review signals. It does not execute inspected code, import inspected modules, send source to a service, or use an LLM. There are no third-party runtime dependencies or API keys.

Project documentation: [PyReview website](https://hhhhlalal.github.io/pyreview-oss/).

## Quick start

Extract the archive and run these commands from the project directory:

```text
python -m pyreview examples
python -m pyreview examples --format json --fail-on never
python -m pyreview path/to/project --min-severity medium
python -m unittest discover -s tests -v
```

The synthetic example intentionally demonstrates findings; a high-severity finding causes the first command to exit 1. The second command demonstrates machine-readable output with finding-based failures disabled. Use Python 3.12 for the tested runtime.

## What is detected?

| ID | Severity | Review prompt |
| --- | --- | --- |
| PY001 | Medium | Mutable defaults on functions and lambdas |
| PY002 | Medium | Bare exception handlers |
| PY003 | High | Direct dynamic evaluation calls |
| PY004 | High | Recognizable shell invocation |
| PY005 | Medium | Direct pickle deserialization |
| PY006 | Low | Exception handler containing only pass |
| PY007 | Medium | Assert statements that may vanish under optimization |

Findings identify potential problems, not proven vulnerabilities. Review their actual context before changing code. Names are recognized literally; aliases, dynamic dispatch, scope and data flow are not resolved. Assertions can be appropriate in tests and internal invariants. See [design and limits](docs/design.md).

## Exit status

- 0: no finding at or above the failure threshold and no detected incomplete scan.
- 1: at least one finding at or above the failure threshold (default: high).
- 2: invalid arguments, source/read errors, or detected incomplete scan due to limits or a linked root.

The visibility filter does not change the failure threshold. JSON output has a versioned schema described in [report format](docs/report.md). Output goes to standard output; redirect it to a file if desired.

## Privacy and safety

The scanner performs local, read-only AST analysis; it does not write to inspected files. Reports omit source excerpts and absolute root paths, but relative file names and line numbers may still reveal project structure. Review reports before sharing. Known child symlinks and reparse points, special files, and common build/virtual-environment directories are excluded. Explicit root links are reported as incomplete. A root path's ancestor directories are trusted, and concurrent malicious filesystem modification is outside the supported threat model. Do not use this as a sandbox on an actively hostile filesystem.

Default budgets: 1,000 Python files, 256,000 bytes per file, 16,000,000 bytes cumulatively, 20,000 directory entries and a depth of 32. Budget limits can be explicitly changed; an oversized file or exhausted budget makes scan coverage incomplete. Reports list skip and error reasons. An exit of 0 is not a certification that a project is safe.

## Development

Run the test suite in the repository directory (no internet needed). Contributions can add precisely defined AST rules with positive and negative synthetic fixtures, and should preserve offline behavior and report privacy. See [contribution guide](CONTRIBUTING.md). The current release is a local deterministic foundation, not a multi-agent service or AI API frontend. Future integrations would need explicit opt-in, cost limits, and data-minimization controls; none is implemented here.

License: [MIT](LICENSE).
