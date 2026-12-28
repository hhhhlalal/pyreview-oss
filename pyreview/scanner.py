"""Bounded, offline syntax-tree inspection of local Python source."""
import ast
import io
import os
import stat
import tokenize
from dataclasses import asdict, dataclass

SKIP = {".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules", ".tox", "build", "dist"}
LEVEL = {"low": 1, "medium": 2, "high": 3}

@dataclass(frozen=True)
class Limits:
    max_files: int = 1000
    max_bytes: int = 256_000
    max_total_bytes: int = 16_000_000
    max_entries: int = 20_000
    max_depth: int = 32

    def __post_init__(self):
        if any(not isinstance(v, int) or v <= 0 for v in vars(self).values()):
            raise ValueError("limits must be positive integers")
        if self.max_depth > 256:
            raise ValueError("max_depth must be <= 256")

@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    column: int
    rule: str
    severity: str
    message: str

RULES = {
    "PY001": ("medium", "Mutable default value may be shared between calls."),
    "PY002": ("medium", "Bare except catches cancellation and process-exit exceptions."),
    "PY003": ("high", "Dynamic code evaluation: verify input is trusted and avoid if possible."),
    "PY004": ("high", "Shell execution requested: review argument construction and trust boundary."),
    "PY005": ("medium", "Deserialization may execute code; never load untrusted pickle input."),
    "PY006": ("low", "Exception is silently discarded; consider explicit handling or documentation."),
    "PY007": ("medium", "Assert is removed in optimized Python; do not use for critical validation."),
}

def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id + "." + node.attr
    return ""

def inspect(tree, path):
    """Heuristics only; no imports, evaluation, scope resolution, or data flow."""
    findings = []

    def add(node, code):
        severity, message = RULES[code]
        findings.append(Finding(path, node.lineno, node.col_offset + 1, code, severity, message))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
                    add(default, "PY001")
                elif isinstance(default, ast.Call) and _name(default.func) in {"list", "dict", "set", "bytearray"}:
                    add(default, "PY001")
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                add(node, "PY002")
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                add(node, "PY006")
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                add(node, "PY003")
            if name in {"os.system", "os.popen"} or (
                name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}
                and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
            ):
                add(node, "PY004")
            if name in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads"}:
                add(node, "PY005")
        if isinstance(node, ast.Assert):
            add(node, "PY007")
    return findings

def scan(root, limits=Limits()):
    """Return stable report; walk only ordinary .py files, never following known links."""
    findings, skipped, errors = [], [], []
    counters = {"entries": 0, "files_seen": 0, "files_scanned": 0, "bytes_read": 0}
    truncated = False

    def issue(target, rel, code):
        target.append({"path": rel, "reason": code})

    def read_file(path, rel, info):
        nonlocal truncated
        counters["files_seen"] += 1
        if info.st_size > limits.max_bytes:
            truncated = True
            issue(skipped, rel, "max_file_bytes")
            return
        remaining = limits.max_total_bytes - counters["bytes_read"]
        if info.st_size > remaining:
            truncated = True
            issue(skipped, rel, "max_total_bytes")
            return
        fd = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            actual = os.fstat(fd)
            if not stat.S_ISREG(actual.st_mode) or (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                issue(skipped, rel, "file_changed")
                return
            with os.fdopen(fd, "rb") as stream:
                fd = None
                bound = min(limits.max_bytes, remaining)
                raw = stream.read(bound)
                counters["bytes_read"] += len(raw)
                after = os.fstat(stream.fileno())
            if len(raw) != actual.st_size or after.st_size != len(raw) or after.st_mtime_ns != actual.st_mtime_ns:
                issue(errors, rel, "file_changed")
                return
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            tree = ast.parse(raw.decode(encoding), filename="<source>", type_comments=False)
            findings.extend(inspect(tree, rel))
            counters["files_scanned"] += 1
        except (SyntaxError, UnicodeError, LookupError, ValueError, RecursionError, MemoryError, OverflowError):
            issue(errors, rel, "source_parse_or_encoding_error")
        except OSError:
            issue(errors, rel, "file_read_error")
        finally:
            if fd is not None:
                os.close(fd)

    def walk(path, rel, depth, info):
        nonlocal truncated
        if stat.S_ISLNK(info.st_mode):
            issue(skipped, rel, "symlink")
        elif stat.S_ISDIR(info.st_mode):
            if depth >= limits.max_depth:
                truncated = True
                issue(skipped, rel, "max_depth")
                return
            # Avoid an unbounded sorted listing.
            children = []
            directory_overflow = False
            try:
                with os.scandir(path) as entries:
                    for entry in entries:
                        if counters["entries"] >= limits.max_entries:
                            truncated = True
                            directory_overflow = True
                            issue(skipped, rel, "max_entries")
                            break
                        counters["entries"] += 1
                        children.append(entry)
            except OSError:
                issue(errors, rel, "directory_read_error")
                return
            # If truncated directory enumeration, avoid filesystem-order dependent subset.
            if directory_overflow:
                return
            for child in sorted(children, key=lambda e: e.name):
                sub = child.name if rel == "." else rel + "/" + child.name
                if child.name in SKIP:
                    continue
                # On Windows skip junctions / other reparse points as well.
                try:
                    child_info = child.stat(follow_symlinks=False)
                    if getattr(child_info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                        issue(skipped, sub, "reparse_point")
                        continue
                except OSError:
                    issue(errors, sub, "stat_error")
                    continue
                walk(child.path, sub, depth + 1, child_info)
        elif stat.S_ISREG(info.st_mode) and path.endswith(".py"):
            if counters["files_seen"] >= limits.max_files:
                truncated = True
                issue(skipped, rel, "max_files")
                return
            read_file(path, rel, info)
        elif not stat.S_ISREG(info.st_mode):
            issue(skipped, rel, "special_file")

    try:
        root = os.fspath(root)
        if not isinstance(root, str):
            raise TypeError("root must be a text path")
        drive, tail = os.path.splitdrive(root)
        separators = os.sep + (os.altsep or "")
        root = drive + (tail.rstrip(separators) or tail[:1])
        info = os.lstat(root)
        if getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            truncated = True
            issue(skipped, ".", "reparse_point")
        elif stat.S_ISLNK(info.st_mode):
            truncated = True
            issue(skipped, ".", "symlink")
        elif not (stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or
                  (stat.S_ISREG(info.st_mode) and root.endswith(".py"))):
            issue(errors, ".", "invalid_root")
        else:
            walk(root, "." if stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) else os.path.basename(root), 0, info)
    except OSError:
        issue(errors, ".", "root_access_error")
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule))
    return {
        "schema_version": 1, "limits": asdict(limits), "counts": counters, "truncated": truncated,
        "findings": [asdict(f) for f in findings],
        "skipped": sorted(skipped, key=lambda r: (r["path"], r["reason"])),
        "errors": sorted(errors, key=lambda r: (r["path"], r["reason"])),
    }
