"""Shared by the build scripts in this folder: write the generated files, or check them."""

import difflib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def finish(files, script, args):
    """Write {path: text}, or with --check compare it with what is on disk. Returns the exit code.

    Line endings are ignored in the comparison, because Git can check the files out with CRLF on Windows.
    """
    if args not in ([], ["--check"]):
        print("usage: python %s [--check]" % script, file=sys.stderr)
        return 2
    stale = 0
    for path, text in files.items():
        name = path.relative_to(ROOT).as_posix()
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        if not args:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print("wrote " + name)
        elif old != text:
            stale += 1
            print("out of date: %s (run python %s)" % (name, script), file=sys.stderr)
            sys.stderr.writelines(list(difflib.unified_diff(
                old.splitlines(True), text.splitlines(True), name, "generated"))[:40])
    return 1 if stale else 0
