"""The tools of the project team (milestone).

Every path is relative to ROOT, the repository root, and every tool refuses a
path outside the folders the runner allows for the agent that is running:
READ_DIRS for reading and WRITE_DIRS for writing (a folder, or one file).
Nothing under agent/ is ever in WRITE_DIRS.

Tools that only read (read_file, list_files, sha256_file, verify_patch_list)
run without asking. Tools that write or run code (write_file, run_python,
load_and_join, build_patch_list) wait at the permission gate, tools.ASK,
like run_shell does: y runs them, n refuses them.

run_python runs the model's code in a separate Python process (python3 -I -B)
in a new temporary folder that holds copies of only the agent's input files
(PY_INPUTS) and an empty out/; afterwards only the expected files (PY_OUTPUTS)
are copied from out/ into the agent's write folder. Its audit hook, which the
code cannot reach, refuses: reading anything but the input copies, out/ and
Python's own library; writing, renaming or deleting outside out/; starting a
process; the network; importing gc, inspect and ctypes. bwrap adds a network
namespace and a read-only / when it works on this machine. The process gets
the environment of run_shell (no keys) and PYTHON_TIMEOUT.
"""
import csv
import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from . import checks, rules
from . import tools as shell_tools
from .tools import Denied, ToolError

ROOT = os.getcwd()
READ_DIRS = []
WRITE_DIRS = []
WRITE_FILES = []    # the files write_file may write; empty means anywhere in WRITE_DIRS
WRITE_CHECK = None  # the Writer's grounding: fn(content) -> why write_file refuses it, or ""; set by the runner
TABLES_DONE = "All expected tables are written. Call submit now."   # run_python's last line when they are
EXPECTED_TABLES = {}  # {path: header} that run_python checks after every run (the Analyst's or the Checker's)
TABLES = {}         # {file name: header} of every table of the request, for compare_tables
# The header a file written with write_file must have, exactly; every row has as many fields.
CSV_HEADERS = {"project/outputs/product-name-review.csv": ["vendorProject", "kev_product", "rows", "likely_same_as",
                                                           "why"]}
CHECK_DIR = "project/outputs/check"
CHECK_DIFF = "project/outputs/check-diff.json"
PREVIEW_LINES = 5
DATA_DIR = "project/data"          # where load_and_join and verify_patch_list read the data
OUTPUTS = "project/outputs"
PRODUCTS = "project/requests/products.csv"
PYTHON_TIMEOUT = 120
MAX_LINES = 200
MAX_CHARS = 20000


_UNSET = object()


def configure(root=None, read_dirs=None, write_dirs=None, data_dir=None, python_inputs=None, python_outputs=None,
              write_files=None, expected_tables=None, tables=None, write_check=_UNSET, tables_done=None):
    global ROOT, READ_DIRS, WRITE_DIRS, DATA_DIR, PY_INPUTS, PY_OUTPUTS, WRITE_FILES, EXPECTED_TABLES, TABLES
    global WRITE_CHECK, TABLES_DONE
    if tables_done is not None:
        TABLES_DONE = tables_done
    if write_check is not _UNSET:
        WRITE_CHECK = write_check
    if expected_tables is not None:
        EXPECTED_TABLES = dict(expected_tables)
    if tables is not None:
        TABLES = dict(tables)
    if write_files is not None:
        WRITE_FILES = list(write_files)
    if python_inputs is not None:
        PY_INPUTS = list(python_inputs)
    if python_outputs is not None:
        PY_OUTPUTS = list(python_outputs)
    if root is not None:
        ROOT = os.path.abspath(root)
    if read_dirs is not None:
        READ_DIRS = list(read_dirs)
    if write_dirs is not None:
        WRITE_DIRS = list(write_dirs)
    if data_dir is not None:
        DATA_DIR = data_dir


def _inside(full, dirs):
    for d in dirs:
        base = os.path.realpath(os.path.join(ROOT, d))
        if full == base or full.startswith(base + os.sep):
            return True
    return False


def resolve(path, mode="read"):
    """The absolute path of path, or Denied when it lies outside the agent's folders."""
    if not isinstance(path, str) or not path.strip():
        raise ToolError("a path is required, relative to the repository root, such as project/outputs/x.csv")
    full = os.path.realpath(os.path.join(ROOT, path.strip()))
    dirs = WRITE_DIRS if mode == "write" else list(dict.fromkeys(READ_DIRS + WRITE_DIRS))
    if not _inside(full, dirs):
        raise Denied(f"denied: {path} is outside the folders this agent may {mode}: {', '.join(dirs) or 'none'}")
    return full


def _gate(action):
    answer = shell_tools.ASK(action) if shell_tools.ASK else False
    if answer is not True:
        reason = f": {answer.strip()}" if isinstance(answer, str) and answer.strip() else ""
        raise Denied(f"denied: permission was not given for {action.splitlines()[0]}{reason}")


def _cut(text):
    if len(text) > MAX_CHARS:
        return text[:MAX_CHARS] + f"\n[truncated: {len(text)} characters in total]"
    return text


# ------------------------------------------------------------- file tools

def read_file(path, start=1, lines=MAX_LINES):
    """Lines start .. start+lines-1 of a text file, with the file's line count."""
    full = resolve(path)
    if not os.path.isfile(full):
        raise ToolError(f"{path} is not a file")
    if full.endswith(".gz"):
        raise ToolError(f"{path} is compressed; read it with code, not read_file")
    start, lines = max(1, int(start)), max(1, min(int(lines), MAX_LINES))
    with open(full, encoding="utf-8", errors="replace") as f:
        all_lines = f.read().splitlines()
    chunk = all_lines[start - 1:start - 1 + lines]
    return {"path": path, "total_lines": len(all_lines), "start": start, "lines_returned": len(chunk),
            "text": _cut("\n".join(chunk))}


def list_files(path="project"):
    """The files and folders in one folder, with their sizes."""
    full = resolve(path)
    if not os.path.isdir(full):
        raise ToolError(f"{path} is not a folder")
    entries = []
    for name in sorted(os.listdir(full)):
        p = os.path.join(full, name)
        entries.append({"name": name + ("/" if os.path.isdir(p) else ""),
                        "bytes": os.path.getsize(p) if os.path.isfile(p) else None})
    return {"path": path, "entries": entries}


def write_file(path, content):
    """Write content to a text file in the agent's write folders (only WRITE_FILES, when set), after the gate."""
    full = resolve(path, "write")
    if WRITE_FILES and not _inside(full, WRITE_FILES):
        raise Denied(f"denied: write_file may write only {', '.join(WRITE_FILES)}; {path} is written by other tools")
    if not isinstance(content, str):
        raise ToolError("content must be text")
    rel = os.path.relpath(full, os.path.realpath(ROOT))
    if rel in CSV_HEADERS:
        rows = list(csv.reader(content.splitlines()))
        want = CSV_HEADERS[rel]
        if not rows or rows[0] != want:
            raise ToolError(f"{rel} must start with the header {','.join(want)}; it starts with "
                            f"{','.join(rows[0]) if rows else '(nothing)'}")
        bad = [i for i, row in enumerate(rows[1:], 2) if len(row) != len(want)]
        if bad:
            raise ToolError(f"{rel}: line {bad[0]} has {len(rows[bad[0] - 1])} fields; every line needs "
                            f"{len(want)} ({','.join(want)}); quote a field that holds a comma")
    if WRITE_CHECK is not None:
        problem = WRITE_CHECK(content)
        if problem:
            raise ToolError(problem)
    first = next((line for line in content.splitlines() if line.strip()), "")[:80]
    _gate(f"write_file {path} ({len(content):,} characters, {content.count(chr(10)) + 1} lines; "
          f"first line: {first})")
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    return {"path": path, "characters": len(content), "lines": content.count("\n") + 1}


def sha256_file(path):
    full = resolve(path)
    h = hashlib.sha256()
    with open(full, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return {"path": path, "bytes": os.path.getsize(full), "sha256": h.hexdigest()}


# ------------------------------------------------------------- run_python
#
# Layers (plan section 5; audit hooks alone are not a sandbox):
# 1. Copy in, copy out. The code runs in a new temporary folder that holds copies of only the
#    agent's input files (PY_INPUTS, at their usual paths) and an empty out/. Afterwards only the
#    expected file names (PY_OUTPUTS) are copied from out/ into the agent's write folder.
#    The real project files are never open to the code.
# 2. An audit hook the code cannot reach. It is built inside a function and keeps everything it
#    uses as locals: its own realpath and fsdecode built on posix.lstat and posix.readlink (a copy
#    of os.path.realpath would still call posixpath and os functions that the code can patch), the
#    builtins it needs, and the folder lists as tuples. The code runs with exec in a fresh dict,
#    after the wrapper's names are deleted from __main__. Importing gc, inspect, ctypes, _ctypes
#    and _posixsubprocess (which starts processes without an audit event) is refused.
# 3. bwrap, when it is installed and works on this machine: no network, / read-only, /home and
#    /tmp hidden, and only out/ writable.

# The child process: read the code from stdin, install the audit hook, run the code.
WRAPPER = r'''
def _install(cfg):
    import posix, sys
    lstat, readlink, getcwd = posix.lstat, posix.readlink, posix.getcwd
    _str, _bytes, _int, _type, _len = str, bytes, int, type, len
    _PermissionError, _OSError = PermissionError, OSError
    encoding = sys.getfilesystemencoding()
    SEP, S_IFMT, S_IFLNK = "/", 0o170000, 0o120000
    WRITE_FLAGS = posix.O_WRONLY | posix.O_RDWR | posix.O_CREAT | posix.O_APPEND | posix.O_TRUNC
    cwd = getcwd()

    def fsdecode(p):
        """str for str, decoded bytes for bytes, None for anything else (a PathLike may change its mind)."""
        t = _type(p)
        if t is _str:
            return p
        if t is _bytes:
            return p.decode(encoding, "surrogateescape")
        return None

    def real(p):
        """os.path.realpath on posix.lstat and posix.readlink only; None when the path cannot be trusted."""
        p = fsdecode(p)
        if p is None:
            return None
        if not p.startswith(SEP):
            p = cwd + SEP + p
        todo = [x for x in p.split(SEP) if x][::-1]
        done, links = "", 0
        while todo:
            name = todo.pop()
            if name == ".":
                continue
            if name == "..":
                done = done.rpartition(SEP)[0]
                continue
            here = done + SEP + name
            try:
                mode = lstat(here).st_mode
            except _OSError:
                done = here
                continue
            if mode & S_IFMT == S_IFLNK:
                links += 1
                if links > 40:
                    return None
                target = readlink(here)
                if target.startswith(SEP):
                    done = ""
                todo.extend([x for x in target.split(SEP) if x][::-1])
            else:
                done = here
        return done or SEP

    def inside(p, dirs):
        r = real(p)
        if r is None:
            return False
        for d in dirs:
            if r == d or r.startswith(d + SEP):
                return True
        return False

    TMP = real(cfg["root"])
    OUT = (real(cfg["out"]),)
    INPUTS = tuple(real(p) for p in cfg["inputs"])
    SYSTEM = tuple(r for r in (real(p) for p in list(sys.path) + ["/usr/share/zoneinfo", "/dev/null"] if p) if r)
    LIST = (TMP,) + SYSTEM
    BLOCKED = ("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
               "os.kill", "os.killpg", "pty.", "socket.", "ctypes.", "os.putenv", "os.unsetenv", "os.chdir",
               "webbrowser.", "urllib.", "http.client.", "ftplib.", "smtplib.", "telnetlib.", "imaplib.", "poplib.")
    IMPORTS = ("gc", "inspect", "ctypes", "_ctypes", "_posixsubprocess")
    CHANGES = ("os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.truncate",
               "os.link", "os.symlink", "os.utime", "shutil.rmtree", "shutil.move", "shutil.make_archive",
               "shutil.unpack_archive")
    COPIES = ("shutil.copyfile", "shutil.copymode", "shutil.copystat")   # (src, dst): src is checked on open
    HINT = "; run_python runs in a temporary folder: read your input files at their usual paths, write only to out/<file name>"

    def hook(event, args):
        if event.startswith(BLOCKED):
            raise _PermissionError("run_python: " + event + " is not allowed")
        if event == "import":
            name = args[0]
            if _type(name) is not _str or name.partition(".")[0] in IMPORTS:
                raise _PermissionError("run_python: importing " + _str(name) + " is not allowed")
        elif event == "open":
            path = args[0]
            mode = args[1] if _len(args) > 1 else None
            flags = args[2] if _len(args) > 2 else None
            if path is None or _type(path) is _int:
                return
            if fsdecode(path) is None:
                raise _PermissionError("run_python: give paths as text (str), not " + _type(path).__name__)
            writing = _type(flags) is _int and flags & WRITE_FLAGS != 0
            if _type(mode) is _str:
                for c in "wax+":
                    if c in mode:
                        writing = True
            if writing:
                if not inside(path, OUT):
                    raise _PermissionError("run_python: writing " + fsdecode(path) + " is not allowed" + HINT)
            elif real(path) not in INPUTS and not inside(path, OUT + SYSTEM):
                raise _PermissionError("run_python: reading " + fsdecode(path) + " is not allowed" + HINT)
        elif event == "os.listdir" or event == "os.scandir":
            path = args[0] if args and args[0] is not None else "."
            if _type(path) is not _int and not inside(path, LIST):
                raise _PermissionError("run_python: listing " + _str(fsdecode(path)) + " is not allowed" + HINT)
        elif event in CHANGES or event in COPIES:
            for a in (args[1:2] if event in COPIES else args):
                if a is None or _type(a) is _int:
                    continue
                if not inside(a, OUT):
                    raise _PermissionError("run_python: " + event + " on " + _str(fsdecode(a)) + " is not allowed" + HINT)

    sys.addaudithook(hook)


def _main():
    import builtins, json, sys, traceback
    cfg = json.loads(sys.argv[1])
    code = sys.stdin.read()
    sys.path.insert(0, cfg["lib"])          # kevlib, read-only; before _install, which allows reading it
    _install(cfg)
    main = sys.modules["__main__"].__dict__
    for name in [n for n in main if not n.startswith("__")]:
        del main[name]
    namespace = {"__name__": "__main__", "__builtins__": builtins}
    try:
        exec(compile(cfg["prelude"], "<imports>", "exec"), namespace)    # its own lines: tracebacks keep the
        exec(compile(code, "<run_python>", "exec"), namespace)           # model's line numbers
    except SystemExit:
        raise
    except BaseException:
        traceback.print_exc()
        sys.exit(1)


_main()
'''

# Run before the model's code, in the same namespace, so a missing import is not a NameError.
PRELUDE = ("import csv, gzip, json, statistics, math\n"
           "from collections import Counter, defaultdict\n"
           "from datetime import date, datetime, timedelta\n")
KEVLIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kevlib.py")   # copied into the sandbox

PY_INPUTS = []    # files (globs allowed) copied into the temporary folder, at their paths relative to ROOT
PY_OUTPUTS = []   # files copied back from out/<file name> to this path, when the code wrote them
_BWRAP_OK = None  # whether bwrap works on this machine; probed once


def _bwrap_argv(exe, tmp):
    argv = [exe, "--ro-bind", "/", "/", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home"]
    for p in sorted({sys.prefix, sys.base_prefix, os.path.dirname(os.path.realpath(sys.executable))}):
        if p.startswith(("/home/", "/tmp/")):       # a Python that lives in a hidden folder
            argv += ["--ro-bind", p, p]
    return argv + ["--ro-bind", tmp, tmp, "--bind", os.path.join(tmp, "out"), os.path.join(tmp, "out"),
                   "--unshare-net", "--unshare-pid", "--die-with-parent", "--new-session", "--chdir", tmp, "--"]


def _bwrap_works(argv):
    global _BWRAP_OK
    if _BWRAP_OK is None:
        try:
            probe = subprocess.run(argv + [sys.executable, "-I", "-c", "pass"], capture_output=True, timeout=20)
            _BWRAP_OK = probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            _BWRAP_OK = False
    return _BWRAP_OK


def _sandbox(tmp):
    """The command prefix and the name of the outer layer: bwrap when it is installed and works, else none."""
    exe = shutil.which("bwrap")
    if exe:
        argv = _bwrap_argv(exe, tmp)
        if _bwrap_works(argv):
            return argv, "bwrap"
    return [], "audit hook"


def _expected_outputs():
    expected = {}
    for path in PY_OUTPUTS:
        name = os.path.basename(path)
        if name in expected:
            raise ToolError(f"two expected outputs share the file name {name}")
        expected[name] = path
    return expected


def _copy_inputs(tmp):
    copied = []
    for pattern in PY_INPUTS:
        for found in sorted(glob.glob(os.path.join(ROOT, pattern))):
            rel = os.path.relpath(found, ROOT)
            src = resolve(rel)                      # inside the read folders, symlinks resolved
            if os.path.isfile(src):
                dst = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
                copied.append(rel)
    return copied


def _copy_outputs(out, expected):
    """Copy the expected regular files from out/ to their paths; list what was left behind."""
    written, left = [], []
    for folder, dirs, files in os.walk(out):
        for name in sorted(files + [d for d in dirs if os.path.islink(os.path.join(folder, d))]):
            src = os.path.join(folder, name)
            rel = os.path.relpath(src, out)
            if rel in expected and stat.S_ISREG(os.lstat(src).st_mode):
                dest = resolve(expected[rel], "write")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copyfile(src, dest, follow_symlinks=False)
                written.append(expected[rel])
            else:
                left.append("out/" + rel)
    return sorted(written), left


def run_python(code):
    """Run Python code in the sandbox, after the gate; return exit code, output and the files copied back."""
    if not isinstance(code, str) or not code.strip():
        raise ToolError("code is required")
    expected = _expected_outputs()
    _gate(f"run_python (copies back only out/{{{','.join(expected)}}}):\n" + code)
    with tempfile.TemporaryDirectory(prefix="run_python-", ignore_cleanup_errors=True) as tmp:
        tmp = os.path.realpath(tmp)
        inputs = _copy_inputs(tmp)
        out = os.path.join(tmp, "out")
        os.mkdir(out)
        lib = os.path.join(tmp, "lib")     # outside out/: the code can read it, not change it
        os.mkdir(lib)
        shutil.copyfile(KEVLIB, os.path.join(lib, "kevlib.py"))
        cfg = {"root": tmp, "out": out, "inputs": [os.path.join(tmp, p) for p in inputs], "lib": lib,
               "prelude": PRELUDE}
        prefix, sandbox = _sandbox(tmp)
        process = subprocess.Popen(prefix + [sys.executable, "-I", "-B", "-c", WRAPPER, json.dumps(cfg)],
                                   cwd=tmp, text=True, encoding="utf-8", errors="replace",
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True, env=shell_tools.child_env())
        try:
            output, _ = process.communicate(code, timeout=PYTHON_TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            output, _ = process.communicate()
            raise ToolError(f"the code ran longer than {PYTHON_TIMEOUT} seconds; partial output: "
                            f"{_cut(output) or '(none)'}") from None
        written, left = _copy_outputs(out, expected)
    result = {"exit_code": process.returncode, "output": _cut(output), "files_written": written,
              "sandbox": sandbox}
    if left:
        result["not_copied"] = left[:20]
        result["expected_names"] = sorted(expected)
    if EXPECTED_TABLES:
        result["previews"] = [_preview(p) for p in written]
        result["table_problems"] = _table_problems()
        if process.returncode == 0 and not result["table_problems"]:
            result["next"] = TABLES_DONE      # the last key, so the last words of the result
    return result


def _read_rows(full):
    """The rows of a CSV file as exact text (no stripping), or None when it does not exist."""
    if not os.path.isfile(full):
        return None
    with open(full, encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.reader(f))


def _preview(path):
    """A written file's header, line count and first PREVIEW_LINES lines after the header."""
    with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    return {"file": path, "lines": len(lines), "header": lines[0][:200] if lines else "",
            "first_lines": [line[:200] for line in lines[1:1 + PREVIEW_LINES]]}


def _table_problems():
    """Which expected table is missing or has a wrong header, with the header the request asks for."""
    problems = []
    for path, header in EXPECTED_TABLES.items():
        rows = _read_rows(os.path.join(ROOT, path))
        name = os.path.basename(path)
        if rows is None:
            problems.append(f"{name}: missing; write it to out/{name} with the header {','.join(header)}")
        elif not rows or rows[0] != list(header):
            got = ",".join(rows[0]) if rows else "(empty file)"
            problems.append(f"{name}: header is {got}; expected {','.join(header)}")
    return problems


# ------------------------------------------------------- fixed-code tools

def _data_file(pattern):
    found = sorted(glob.glob(os.path.join(resolve(DATA_DIR), pattern)))
    if len(found) != 1:
        raise ToolError(f"expected one file {pattern} in {DATA_DIR}, found {len(found)}")
    return found[0]


# The data folder that verify_data passed in this run (its real path), or None. The model cannot set it:
# only verify_data does, and the runner clears it with reset_run() at the start of every run.
_VERIFIED = None
DATA_SUFFIXES = (".csv", ".json", ".gz")      # data files that README.md must list
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_BYTES = re.compile(r"\d{1,3}(,\d{3})*|\d+")


def reset_run():
    """Start of a run: no data folder is verified yet."""
    global _VERIFIED
    _VERIFIED = None


def _readme_table(path):
    """{file name: (bytes, sha256)} from the rows of README.md such as | `name` | ... | 1,122,340 | `sha256` |.
    The size is the cell just before the hash. Names with a folder in them are left out (subfolders are ignored)."""
    table, twice = {}, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            found = [i for i, c in enumerate(cells) if _HEX64.fullmatch(c.strip("`").strip())]
            if len(found) != 1 or found[0] < 2:
                continue
            i = found[0]
            name, size = cells[0].strip("`").strip(), cells[i - 1].strip("`").strip()
            if not name or "/" in name or "\\" in name or name in (".", "..") or not _BYTES.fullmatch(size):
                continue
            if name in table:
                twice.append(name)
            table[name] = (int(size.replace(",", "")), cells[i].strip("`").strip().lower())
    return table, twice


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def verify_data():
    """Loader: check every file that DATA_DIR/README.md lists (size and SHA-256), and that every data file
    directly in DATA_DIR is listed. Sets the flag that lets load_and_join run in this run."""
    global _VERIFIED
    _VERIFIED = None
    folder = resolve(DATA_DIR)
    readme = os.path.join(folder, "README.md")
    if not os.path.isfile(readme):
        raise ToolError(f"{DATA_DIR}/README.md does not exist; it must list each data file's size and SHA-256")
    table, twice = _readme_table(readme)
    if not table:
        raise ToolError(f"{DATA_DIR}/README.md has no row such as | `file name` | ... | 1,122,340 | `sha256` |")
    files = []
    for name, (expected_bytes, expected_sha) in sorted(table.items()):
        full = os.path.join(folder, name)
        entry = {"name": name, "bytes": None, "sha256": None,
                 "expected_bytes": expected_bytes, "expected_sha256": expected_sha, "ok": False}
        if not os.path.isfile(full):
            entry["problem"] = "missing"
        else:
            resolve(os.path.join(DATA_DIR, name))           # a link out of the folder is denied
            entry["bytes"], entry["sha256"] = os.path.getsize(full), _hash(full)
            problems = [what for what, bad in (("bytes differ", entry["bytes"] != expected_bytes),
                                               ("sha256 differs", entry["sha256"] != expected_sha)) if bad]
            if name in twice:
                problems.append("listed more than once")
            entry["ok"] = not problems
            if problems:
                entry["problem"] = ", ".join(problems)
        files.append(entry)
    for name in sorted(os.listdir(folder)):
        full = os.path.join(folder, name)
        if name in table or not name.endswith(DATA_SUFFIXES) or not os.path.isfile(full):
            continue                                        # listed, not a data file, or a subfolder
        files.append({"name": name, "bytes": os.path.getsize(full), "sha256": _hash(full),
                      "expected_bytes": None, "expected_sha256": None, "ok": False,
                      "problem": "not listed in README.md"})
    verified = all(f["ok"] for f in files)
    if verified:
        _VERIFIED = os.path.realpath(folder)
    return {"data_dir": DATA_DIR, "verified": verified, "files": files}


def _epss_score_date(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        first = f.readline()
    meta = dict(part.split(":", 1) for part in first.strip().lstrip("#").split(",") if ":" in part)
    return meta.get("score_date")


def load_and_join():
    """Loader: read the KEV CSV and JSON and the EPSS file from DATA_DIR, join them on the CVE ID,
    write project/outputs/kev_epss.csv and project/outputs/load-summary.json.
    Refuses until verify_data has passed for DATA_DIR in this run, and when the KEV JSON is missing or its
    dateReleased is not the day of the EPSS score_date."""
    if _VERIFIED is None or _VERIFIED != os.path.realpath(resolve(DATA_DIR)):
        raise ToolError("verify_data has not passed in this run")
    kev_csv = _data_file("known_exploited_vulnerabilities.csv")
    epss_gz = _data_file("epss_scores-*.csv.gz")
    kev_json = os.path.join(resolve(DATA_DIR), "known_exploited_vulnerabilities.json")
    if not os.path.isfile(kev_json):
        raise ToolError(f"{DATA_DIR}/known_exploited_vulnerabilities.json is missing; the reference date "
                        f"(dateReleased) and catalogVersion come from it")
    with open(kev_json, encoding="utf-8") as f:
        data = json.load(f)
    released, score_date = str(data.get("dateReleased") or ""), str(_epss_score_date(epss_gz) or "")
    if not released[:10] or released[:10] != score_date[:10]:
        raise ToolError(f"the KEV dateReleased ({released or 'none'}) and the EPSS score_date "
                        f"({score_date or 'none'}) are not the same day")
    out_csv = resolve(f"{OUTPUTS}/kev_epss.csv", "write")
    out_json = resolve(f"{OUTPUTS}/load-summary.json", "write")
    _gate(f"load_and_join: read the KEV and EPSS files in {DATA_DIR}, "
          f"write {OUTPUTS}/kev_epss.csv and {OUTPUTS}/load-summary.json")

    with open(kev_csv, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        kev_fields = list(reader.fieldnames or [])
        kev = [r for r in reader if r.get("cveID")]
    cves = [r["cveID"].strip() for r in kev]
    wanted = set(cves)

    json_info = {"catalogVersion": data.get("catalogVersion"), "dateReleased": data.get("dateReleased"),
                 "count": data.get("count"), "vulnerabilities": len(data.get("vulnerabilities") or [])}

    scores, epss_rows, comment = {}, 0, ""
    with gzip.open(epss_gz, "rt", encoding="utf-8", newline="") as f:
        first = f.readline()
        if first.startswith("#"):
            comment = first.strip().lstrip("#")
        else:
            f.seek(0)
        for r in csv.DictReader(f):
            epss_rows += 1
            if r["cve"] in wanted:
                scores[r["cve"]] = (r["epss"], r["percentile"])
    meta = dict(part.split(":", 1) for part in comment.split(",") if ":" in part)

    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    with open(out_csv, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=kev_fields + ["epss", "percentile"], extrasaction="ignore")
        w.writeheader()
        for r in kev:
            epss, pct = scores.get(r["cveID"].strip(), ("", ""))
            w.writerow({**r, "epss": epss, "percentile": pct})

    without = [c for c in cves if c not in scores]
    summary = {"data_dir": DATA_DIR, "kev_csv": os.path.relpath(kev_csv, ROOT), "kev_rows": len(kev),
               "kev_unique_cves": len(wanted), "kev_duplicate_rows": len(kev) - len(wanted),
               "kev_json": json_info,
               "json_count_equals_csv_rows": json_info["count"] == len(kev) if json_info["count"] is not None else None,
               "epss_file": os.path.relpath(epss_gz, ROOT), "epss_model_version": meta.get("model_version"),
               "epss_score_date": meta.get("score_date"), "epss_rows": epss_rows,
               "kev_with_epss": len(wanted) - len(set(without)), "kev_without_epss": len(set(without)),
               "kev_without_epss_first": without[:20],
               "outputs": [f"{OUTPUTS}/kev_epss.csv", f"{OUTPUTS}/load-summary.json"]}
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return summary


def build_patch_list():
    """Prioritizer: apply the fixed matching and ordering rules (rules.py) to project/outputs/kev_epss.csv
    and project/requests/products.csv, write project/outputs/patch-list.csv."""
    joined = resolve(f"{OUTPUTS}/kev_epss.csv")
    products = resolve(PRODUCTS)
    out = resolve(f"{OUTPUTS}/patch-list.csv", "write")
    _gate(f"build_patch_list: apply the fixed rules to {OUTPUTS}/kev_epss.csv and {PRODUCTS}, "
          f"write {OUTPUTS}/patch-list.csv")
    with open(joined, encoding="utf-8", newline="") as f:
        kev = list(csv.DictReader(f))
    with open(products, encoding="utf-8-sig", newline="") as f:
        product_rows = list(csv.DictReader(f))
    rows = rules.patch_list(kev, product_rows)
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rules.FIELDS)
        w.writeheader()
        w.writerows(rows)

    keys = rules.product_keys(product_rows)
    per_product = {f"{v} | {p}": 0 for v, p in sorted(keys)}
    for r in rows:
        per_product[f"{r['vendorProject']} | {r['product']}"] += 1
    vendors = {v for v, _ in keys}
    others = {}
    for r in kev:
        v, p = r.get("vendorProject", "").strip(), r.get("product", "").strip()
        if v in vendors and (v, p) not in keys:
            others[f"{v} | {p}"] = others.get(f"{v} | {p}", 0) + 1
    result = {"output": f"{OUTPUTS}/patch-list.csv", "rows": len(rows),
              "rows_per_product": per_product,
              "products_with_no_match": [k for k, n in per_product.items() if n == 0],
              "other_products_of_listed_vendors": dict(sorted(others.items(), key=lambda kv: (-kv[1], kv[0]))),
              "first_ten": [{k: r[k] for k in ("rank", "cveID", "product", "epss")} for r in rows[:10]]}
    return _bounded(result, PATCH_RESULT_CHARS)


PATCH_RESULT_CHARS = 3000   # build_patch_list's result fits the loop's clip; the full list is in patch-list.csv
TRIM_ORDER = ("other_products_of_listed_vendors", "rows_per_product", "products_with_no_match")


def _bounded(result, limit):
    """result, with the lists of TRIM_ORDER cut from the end (in that order) until its JSON is under limit
    characters; each cut list gets <name>_total, its full length, so the cut is visible."""
    def size(r):
        return len(json.dumps(r))
    for key in TRIM_ORDER:
        full = result[key]
        items = list(full.items()) if isinstance(full, dict) else list(full)
        shown = len(items)
        while shown and size(result) >= limit:
            shown -= 1
            result[key] = dict(items[:shown]) if isinstance(full, dict) else items[:shown]
            result[f"{key}_total"] = len(items)
    if size(result) >= limit:
        raise ToolError(f"build_patch_list: the result does not fit in {limit} characters")
    return result


def verify_patch_list():
    """Checker: check project/outputs/patch-list.csv against the raw KEV and EPSS files with checks.py.
    Fixed code on fixed paths: it reads products.csv and patch-list.csv itself, not through the agent's folders."""
    patch = os.path.join(ROOT, OUTPUTS, "patch-list.csv")
    if not os.path.isfile(patch):
        raise ToolError(f"{OUTPUTS}/patch-list.csv does not exist")
    return checks.verify(_data_file("known_exploited_vulnerabilities.csv"), _data_file("epss_scores-*.csv.gz"),
                         os.path.join(ROOT, PRODUCTS), patch)


def compare(tables=None):
    """Every cell of project/outputs/X.csv against project/outputs/check/X.csv, as exact text, for every table
    of the request; writes project/outputs/check-diff.json and returns the comparison with the first 20
    differences. Row 0 is the header line; row 1 is the first data row. first_cell is the first cell of the
    Analyst's row, which names the row in most tables."""
    tables = TABLES if tables is None else tables
    if not tables:
        raise ToolError("no tables to compare")
    agree, differences, missing = [], [], []
    for name in tables:
        analyst = _read_rows(os.path.join(ROOT, OUTPUTS, name))
        checker = _read_rows(os.path.join(ROOT, CHECK_DIR, name))
        if analyst is None or checker is None:
            missing.append({"table": name, "analyst": "missing" if analyst is None else "present",
                            "checker": "missing" if checker is None else "present"})
            continue
        found = []
        header = max(analyst[:1], checker[:1], key=len)[0] if (analyst or checker) else []
        for r in range(max(len(analyst), len(checker))):
            a = analyst[r] if r < len(analyst) else None
            c = checker[r] if r < len(checker) else None
            for col in range(max(len(a or []), len(c or []))):
                va = a[col] if a is not None and col < len(a) else None
                vc = c[col] if c is not None and col < len(c) else None
                if va != vc:
                    found.append({"table": name, "row": r,
                                  "first_cell": a[0] if a else None,
                                  "column": header[col] if col < len(header) else f"#{col + 1}",
                                  "analyst": va, "checker": vc})
        if found:
            differences += found
        else:
            agree.append(name)
    verdict = "agree" if len(agree) == len(tables) else "disagree"
    full = {"tables": len(tables), "agree": agree,
            "disagree_tables": sorted({d["table"] for d in differences} | {m["table"] for m in missing}),
            "missing": missing, "differences": len(differences), "disagree": differences, "verdict": verdict}
    out = os.path.join(ROOT, CHECK_DIFF)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(full, f, indent=2, ensure_ascii=False)
    return {**full, "disagree": differences[:20], "diff_file": CHECK_DIFF}


def compare_tables():
    """Checker: compare_tables, after the gate (it writes check-diff.json)."""
    _gate(f"compare_tables: compare every cell of {OUTPUTS}/X.csv with {CHECK_DIR}/X.csv, write {CHECK_DIFF}")
    return compare()


# ------------------------------------------------------------ definitions

def _tool(name, fn, description, properties=None, required=()):
    return {"name": name, "fn": fn, "description": description,
            "parameters": {"type": "object", "properties": properties or {}, "required": list(required),
                           "additionalProperties": False}}


PATH = {"type": "string", "description": "A path relative to the repository root, such as project/outputs/kev_epss.csv"}

TOOLS = {t["name"]: t for t in [
    _tool("read_file", read_file,
          "Read up to 200 lines of a text file in your folders, from line start. Returns the lines and the file's "
          "total line count.",
          {"path": PATH, "start": {"type": "integer", "description": "First line, from 1 (default 1)"},
           "lines": {"type": "integer", "description": "How many lines, at most 200 (default 200)"}}, ["path"]),
    _tool("list_files", list_files, "List the files of one folder in your folders, with their sizes.",
          {"path": PATH}, ["path"]),
    _tool("write_file", write_file,
          "Write a whole text file in your write folders (it replaces the file). Waits for the human's approval.",
          {"path": PATH, "content": {"type": "string", "description": "The complete text of the file"}},
          ["path", "content"]),
    _tool("sha256_file", sha256_file, "The size in bytes and the SHA-256 hash of a file in your folders.",
          {"path": PATH}, ["path"]),
    _tool("run_python", run_python,
          "Run a Python 3 program (standard library only: csv, gzip, json, statistics, collections, datetime ...) "
          "after the human's approval, in a temporary folder that holds copies of your input files at their usual "
          "paths (such as project/outputs/kev_epss.csv) and an empty folder out/. Write each table to "
          "out/<file name>; afterwards only the expected file names are copied to your write folder. No processes, "
          "no network; it stops after 120 seconds. Print what you need to see; returns the exit code, the output "
          "and the files copied back.",
          {"code": {"type": "string", "description": "The complete Python program"}}, ["code"]),
    _tool("verify_data", verify_data,
          "Check the data folder of this run against its README.md: the size and SHA-256 of every file the README "
          "lists, and that every data file (csv, json, gz) directly in the folder is listed. Returns verified "
          "(true or false) and one entry per file with bytes, sha256, the expected values, ok and the problem. "
          "load_and_join runs only after verify_data returned verified true in this run."),
    _tool("load_and_join", load_and_join,
          "After verify_data passed: read the KEV CSV and JSON and the EPSS file from the data folder, check that "
          "dateReleased and the EPSS score_date are the same day, join them on the CVE ID, and write "
          "project/outputs/kev_epss.csv (every KEV column plus epss and percentile, empty when EPSS has no score) "
          "and project/outputs/load-summary.json. Returns the summary: row counts, versions, dates, missing scores."),
    _tool("build_patch_list", build_patch_list,
          "Apply the fixed matching and ordering rules to project/outputs/kev_epss.csv and "
          "project/requests/products.csv and write the full list to project/outputs/patch-list.csv. Returns, in "
          "under 3,000 characters: the row count, the rows per product, the products with no match, the other KEV "
          "product names of the listed vendors with their counts, and ranks 1 to 10 (rank, cveID, product, epss). "
          "A list cut to fit has <name>_total, its full length."),
    _tool("verify_patch_list", verify_patch_list,
          "Check project/outputs/patch-list.csv against the raw KEV and EPSS files with independent code: "
          "the right rows, the right values, the order of the rule, the reasons. The result goes to the runner, "
          "not to you."),
    _tool("compare_tables", compare_tables,
          "Compare every cell of each table of the request in project/outputs/ with your copy in "
          "project/outputs/check/, as exact text, and write project/outputs/check-diff.json. The result goes to "
          "the runner, not to you."),
]}

# The results of these tools hold the Analyst's values: the loop shows the model only a placeholder.
# The stuck counter refuses a call that repeats an earlier one exactly, which is right for a tool whose result
# depends only on its arguments (run_python: the same code on the same copied inputs). These tools read state
# that other calls change (the verify_data flag, files written since), so the same call may rightly run again.
for _name in ("load_and_join", "compare_tables", "verify_patch_list", "read_file"):
    TOOLS[_name]["repeatable"] = True

for _name in ("verify_patch_list", "compare_tables"):
    TOOLS[_name]["private"] = True


def get(names):
    return [TOOLS[n] for n in names]
