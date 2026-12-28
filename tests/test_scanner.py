import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from pyreview.scanner import Limits, scan

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def file(self, name, contents):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(contents if isinstance(contents, bytes) else contents.encode())
        return p

    def test_all_rules_and_locations(self):
        self.file("all.py", "def f(a=[], *, b=dict()):\n    try:\n        eval(a)\n    except:\n        pass\n    subprocess.run(a, shell=True)\n    pickle.loads(a)\n    assert a\n")
        result = scan(self.root)
        self.assertEqual([f["rule"] for f in result["findings"]], ["PY001","PY001","PY003","PY002","PY006","PY004","PY005","PY007"])
        self.assertEqual(result["findings"][0]["line"], 1)
        self.assertEqual(result["findings"][0]["column"], 9)
        self.assertEqual(result["counts"]["files_scanned"], 1)

    def test_deterministic(self):
        self.file("z.py", "assert True")
        self.file("a.py", "eval('SENSITIVE')")
        self.assertEqual(scan(self.root), scan(self.root))
        self.assertEqual([f["path"] for f in scan(self.root)["findings"]], ["a.py", "z.py"])

    def test_no_execution_or_source_leak(self):
        f = self.file("probe.py", "open('SHOULD_NOT_EXIST','w').write('secret-content')\neval('SECRET_INPUT')")
        result = scan(f)
        encoded = json.dumps(result)
        self.assertNotIn("SECRET_INPUT", encoded)
        self.assertNotIn(str(self.root), encoded)
        self.assertFalse((self.root / "SHOULD_NOT_EXIST").exists())
        self.assertFalse(Path("SHOULD_NOT_EXIST").exists())

    def test_encoding(self):
        self.file("latin.py", b"# coding: latin-1\nx='\xe9'\nassert x")
        self.assertEqual(scan(self.root)["findings"][0]["rule"], "PY007")

    def test_bad_syntax_and_encoding(self):
        self.file("a.py", "syntax error SOME_PRIVATE_STRING")
        self.file("b.py", b"# coding: bogus-encoding\na=3")
        report = scan(self.root)
        self.assertEqual(len(report["errors"]), 2)
        self.assertNotIn("SOME_PRIVATE_STRING", json.dumps(report))

    def test_exclusions(self):
        self.file(".git/x.py", "eval('x')")
        self.file("venv/x.py", "eval('x')")
        self.file("__pycache__/x.py", "eval('x')")
        self.file("a.txt", "eval('x')")
        self.file("actual.py", "pass")
        self.assertEqual(scan(self.root)["counts"]["files_scanned"], 1)

    def test_size_budget(self):
        self.file("a.py", "pass\n" * 100)
        self.file("b.py", "pass\n")
        report = scan(self.root, Limits(max_bytes=20))
        self.assertEqual(report["counts"]["bytes_read"], 5)
        self.assertIn({"path":"a.py","reason":"max_file_bytes"}, report["skipped"])
        self.assertTrue(report["truncated"])

    def test_total_budget(self):
        self.file("a.py", "pass\n")
        self.file("b.py", "pass\n")
        report = scan(self.root, Limits(max_total_bytes=5))
        self.assertEqual(report["counts"]["bytes_read"], 5)
        self.assertTrue(report["truncated"])

    def test_empty_file_after_total_budget(self):
        self.file("a.py", "pass")
        self.file("b.py", "")
        report = scan(self.root, Limits(max_total_bytes=4))
        self.assertFalse(report["truncated"])
        self.assertEqual(report["counts"]["files_scanned"], 2)

    def test_file_limit_exact_then_overflow(self):
        self.file("a.py", "pass")
        self.assertFalse(scan(self.root, Limits(max_files=1))["truncated"])
        self.file("b.py", "pass")
        result = scan(self.root, Limits(max_files=1))
        self.assertTrue(result["truncated"])
        self.assertEqual(result["counts"]["files_seen"], 1)

    def test_entries_limit(self):
        self.file("a.py", "pass")
        self.assertFalse(scan(self.root, Limits(max_entries=1))["truncated"])
        self.file("b.py", "pass")
        report = scan(self.root, Limits(max_entries=1))
        self.assertTrue(report["truncated"])
        self.assertEqual(report["counts"]["entries"], 1)
        self.assertEqual(report["counts"]["files_scanned"], 0)

    def test_depth_limit(self):
        self.file("deep/nested/a.py", "pass")
        self.assertTrue(scan(self.root, Limits(max_depth=1))["truncated"])

    def test_symlink(self):
        self.file("real.py", "assert True")
        try:
            (self.root / "link.py").symlink_to(self.root / "real.py")
            (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("Symlink creation unavailable")
        result = scan(self.root)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual({x["reason"] for x in result["skipped"]}, {"symlink"})
        linked_root = scan(str(self.root / "loop") + os.sep)
        self.assertTrue(linked_root["truncated"])
        self.assertEqual(linked_root["counts"]["files_scanned"], 0)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO test")
    def test_fifo(self):
        os.mkfifo(self.root / "pipe.py")
        self.assertEqual(scan(self.root)["skipped"], [{"path":"pipe.py","reason":"special_file"}])

    def test_missing_root(self):
        self.assertEqual(scan(self.root / "missing")["errors"][0]["reason"], "root_access_error")

    def test_invalid_root(self):
        f = self.file("x.txt", "pass")
        self.assertEqual(scan(f)["errors"][0]["reason"], "invalid_root")

    def test_limits_validation(self):
        with self.assertRaises(ValueError):
            Limits(max_files=0)
        with self.assertRaises(ValueError):
            Limits(max_depth=5000)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "pyreview", str(self.root), *args], capture_output=True, text=True, timeout=10)

    def test_cli_json_exit_and_filter(self):
        self.file("a.py", "eval('x')\nassert True")
        result = self.cli("--format", "json", "--min-severity", "high")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(json.loads(result.stdout)["findings"]), 1)
        self.assertEqual(self.cli("--fail-on", "never").returncode, 0)

    def test_cli_filter_does_not_hide_failure(self):
        self.file("a.py", "assert True")
        self.assertEqual(self.cli("--min-severity", "high", "--fail-on", "low").returncode, 1)

    def test_cli_error_exit(self):
        self.file("bad.py", "???")
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.cli("--max-files", "0").returncode, 2)

    def test_clean_code(self):
        self.file("a.py", "def f(a=None):\n    if a is None: a=[]\n    return a")
        result = self.cli()
        self.assertEqual(result.returncode, 0)
        self.assertIn("0 visible findings", result.stdout)

if __name__ == "__main__":
    unittest.main()
