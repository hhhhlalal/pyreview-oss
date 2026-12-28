# Test report — v0.1.0

Environment: Python 3.12.16, Linux. No network access or external API calls were used by these tests.

Run from the source root:

```text
python -m unittest discover -s tests -v
python -m pyreview examples --format json --fail-on never
```

Observed results: 21 unit/integration tests passed; no skipped tests. CLI smoke test processed one synthetic file and emitted six findings; exit 0 with --fail-on never, truncated false. Tests exercise all rule IDs, deterministic paths, no source execution or literal-source leakage, legacy encoding and invalid bytes/syntax, budget enforcement, symlink and FIFO exclusions, invalid roots, and CLI exit thresholds.

Not verified: Windows, macOS, Python 3.10/3.11 or other versions, hostile concurrent filesystem mutation, CPU/memory resource exhaustion, external integrations. The release implements no LLM integration or network functionality.
