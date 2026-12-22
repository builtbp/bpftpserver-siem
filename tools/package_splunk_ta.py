#!/usr/bin/env python3
"""Build the Splunk add-on package: TA-bpftpserver-<version>.tgz.

The archive has one top-level folder, TA-bpftpserver, and holds the files of
splunk/TA-bpftpserver, LICENSE and NOTICE. It is reproducible: entries are sorted, timestamps,
owners and modes are fixed, text files are written with LF line endings (so a
Windows checkout with CRLF gives the same bytes), and the gzip header carries
no name or time.

Run:  python3 tools/package_splunk_ta.py [--out-dir DIR]
Check with AppInspect (pip install splunk-appinspect):
      splunk-appinspect inspect dist/TA-bpftpserver-<version>.tgz
"""

import argparse
import configparser
import gzip
import io
import pathlib
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "splunk" / "TA-bpftpserver"
APP_NAME = "TA-bpftpserver"
MTIME = 1735689600  # 2025-01-01T00:00:00Z, fixed for reproducibility
SKIP_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
SKIP_SUFFIXES = (".pyc", ".swp", ".bak", ".orig", "~")
SKIP_DIRS = {"__pycache__", ".git", "local"}
ROOT_FILES = ("LICENSE", "NOTICE")  # the license asks for a copy of both in every package


def app_version(app_dir=APP_DIR):
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string((app_dir / "default" / "app.conf").read_text(encoding="utf-8"))
    launcher = cp.get("launcher", "version")
    ident = cp.get("id", "version")
    if launcher != ident:
        raise SystemExit("app.conf: [launcher] version %s differs from [id] version %s" % (launcher, ident))
    return launcher


def collect(app_dir=APP_DIR):
    files = []
    for path in sorted(app_dir.rglob("*")):
        rel = path.relative_to(app_dir)
        if path.is_symlink():
            raise SystemExit("symlink in the add-on, refusing to package: %s" % rel)
        if path.is_dir():
            continue
        if SKIP_DIRS & set(rel.parts[:-1]):
            continue
        if path.name in SKIP_NAMES or path.name.endswith(SKIP_SUFFIXES):
            continue
        files.append((rel.as_posix(), path))
    return sorted(files + [(name, ROOT / name) for name in ROOT_FILES])


def read_normalised(path):
    data = path.read_bytes()
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return data  # binary: keep as is
    return data.replace(b"\r\n", b"\n")


def build(out_dir, app_dir=APP_DIR):
    version = app_version(app_dir)
    out = pathlib.Path(out_dir) / ("%s-%s.tgz" % (APP_NAME, version))
    out.parent.mkdir(parents=True, exist_ok=True)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs = set()
        files = collect(app_dir)
        for rel, _ in files:
            parts = rel.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                dirs.add("/".join(parts[:i]))
        for d in [""] + sorted(dirs):
            info = tarfile.TarInfo(APP_NAME + ("/" + d if d else ""))
            info.type = tarfile.DIRTYPE
            info.mode, info.mtime = 0o755, MTIME
            tar.addfile(info)
        for rel, path in files:
            data = read_normalised(path)
            info = tarfile.TarInfo("%s/%s" % (APP_NAME, rel))
            info.size, info.mode, info.mtime = len(data), 0o644, MTIME
            tar.addfile(info, io.BytesIO(data))
    with open(out, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0, compresslevel=9) as gz:
            gz.write(raw.getvalue())
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out-dir", default=str(ROOT / "dist"))
    args = ap.parse_args(argv)
    print(build(args.out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
