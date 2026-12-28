"""Command-line interface, no third-party dependencies."""
import argparse
import json
from .scanner import LEVEL, Limits, scan

def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline Python source review")
    parser.add_argument("path", help="Local .py file or directory")
    parser.add_argument("--format", choices=("json", "text"), default="text")
    parser.add_argument("--min-severity", choices=tuple(LEVEL), default="low")
    parser.add_argument("--fail-on", choices=(*LEVEL, "never"), default="high")
    for key, default in vars(Limits()).items():
        parser.add_argument("--" + key.replace("_", "-"), type=int, default=default)
    args = parser.parse_args(argv)
    try:
        limits = Limits(**{key: getattr(args, key) for key in vars(Limits())})
    except ValueError as error:
        parser.error(str(error))
    report = scan(args.path, limits)
    fail = args.fail_on != "never" and any(LEVEL[f["severity"]] >= LEVEL[args.fail_on] for f in report["findings"])
    report["findings"] = [f for f in report["findings"] if LEVEL[f["severity"]] >= LEVEL[args.min_severity]]
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        for f in report["findings"]:
            path = json.dumps(f["path"], ensure_ascii=True)
            print(f"{path}:{f['line']}:{f['column']} [{f['severity']}/{f['rule']}] {f['message']}")
        for kind in ("skipped", "errors"):
            for item in report[kind]:
                print(f"{kind}: {json.dumps(item['path'])} ({item['reason']})")
        print(f"Scanned {report['counts']['files_scanned']} files; {len(report['findings'])} visible findings; truncated={report['truncated']}")
    if report["errors"] or report["truncated"]:
        return 2
    return int(fail)

if __name__ == "__main__":
    raise SystemExit(main())
