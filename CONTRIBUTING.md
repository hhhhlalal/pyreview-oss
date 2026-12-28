# Contributing

Use a separate branch for changes, describe the real review problem, add synthetic fixtures and automated tests, and execute:
```text
python -m unittest discover -s tests -v
```
Rules should avoid emitting raw source, values, credentials or absolute paths. Prefer stable rule identifiers and conservative descriptions. Do not add hidden dependencies, telemetry, automatic external requests or executable fixture imports. Document false positives, false negatives and unsupported platforms. Do not include private source or student/lab material without authorization.
