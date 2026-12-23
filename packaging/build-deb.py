#!/usr/bin/env python3
"""Builds the APexShell Debian package (.deb) from a Linux APex binary.

The archive is written directly (ar + tar.gz) with fixed timestamps and
ownership, so the output is byte-for-byte reproducible and the script runs on
Windows, Linux, and macOS alike.

Usage:
    python packaging/build-deb.py [--binary PATH] [--out DIR] [--arch amd64]

Defaults:
    --binary  target/x86_64-unknown-linux-musl/release/APex  (or target/release/APex)
    --out     dist
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import pathlib
import sys
import tarfile

PACKAGE = "apexshell"
VERSION = "0.0.1"
MAINTAINER = "APex <arvinokavindrasubagus-svg@users.noreply.github.com>"
SECTION = "utils"
PRIORITY = "optional"
EPOCH = 0

COPYRIGHT = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: APex
Source: https://github.com/arvinokavindrasubagus-svg/APex

Files: *
Copyright: 2026 APex
License: MIT

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

CHANGELOG = """apexshell (0.0.1) unstable; urgency=medium

  * Initial release.

 -- APex <arvinokavindrasubagus-svg@users.noreply.github.com>  Tue, 23 Dec 2026 12:00:00 +0000
"""


def tar_add(
    tar: tarfile.TarFile,
    name: str,
    kind: str,
    data: bytes = b"",
    mode: int = 0o644,
    link: str = "",
) -> None:
    info = tarfile.TarInfo(name)
    info.mtime = EPOCH
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mode = mode
    if kind == "dir":
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    elif kind == "link":
        info.type = tarfile.SYMTYPE
        info.linkname = link
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def tar_gz(entries: list[tuple]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for entry in entries:
            tar_add(tar, *entry)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=EPOCH, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def ar_archive(members: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        out += f"{name:<16}{EPOCH:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode("ascii")
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def build(binary: pathlib.Path, out_dir: pathlib.Path, arch: str) -> pathlib.Path:
    payload = binary.read_bytes()
    md5 = hashlib.md5(payload).hexdigest()
    installed_kb = (len(payload) + 1023) // 1024
    dynamic = b"ld-linux" in payload or b"/lib64/ld-" in payload
    control = (
        f"Package: {PACKAGE}\n"
        f"Version: {VERSION}\n"
        f"Architecture: {arch}\n"
        f"Maintainer: {MAINTAINER}\n"
        f"Installed-Size: {installed_kb}\n"
        f"Section: {SECTION}\n"
        f"Priority: {PRIORITY}\n"
        + ("Depends: libc6\n" if dynamic else "")
        + "Description: APex command shell for Windows-style security work on Linux\n"
        " The APex of shells: a focused command-line environment for authorized\n"
        " security testing, diagnostics, and system intelligence. Native Rust,\n"
        " no external runtime, 224 registered commands across 19 modules.\n"
        " .\n"
        " This build runs on Linux. Commands that depend on Windows\n"
        " (powershell.exe, the Windows registry, WMI, Win32 console APIs) report\n"
        " \"This command requires Windows.\" instead of running.\n"
    ).encode("utf-8")

    entries = [
        ("./usr", "dir", b"", 0o755),
        ("./usr/bin", "dir", b"", 0o755),
        ("./usr/bin/APex", "file", payload, 0o755),
        ("./usr/bin/apex", "link", b"", 0o777, "APex"),
        ("./usr/share", "dir", b"", 0o755),
        ("./usr/share/doc", "dir", b"", 0o755),
        (f"./usr/share/doc/{PACKAGE}", "dir", b"", 0o755),
        (f"./usr/share/doc/{PACKAGE}/copyright", "file", COPYRIGHT.encode("utf-8")),
        (f"./usr/share/doc/{PACKAGE}/changelog.Debian", "file", CHANGELOG.encode("utf-8")),
    ]
    control_entries = [
        ("./control", "file", control),
        ("./md5sums", "file", f"{md5}  usr/bin/APex\n".encode("ascii")),
    ]

    deb = ar_archive(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", tar_gz(control_entries)),
            ("data.tar.gz", tar_gz(entries)),
        ]
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"APexShell_{VERSION}_{arch}.deb"
    out.write_bytes(deb)
    print(f"package: {out}")
    print(f"size:    {len(deb)} bytes")
    print(f"sha256:  {hashlib.sha256(deb).hexdigest()}")
    return out


def default_binary() -> pathlib.Path:
    root = pathlib.Path(__file__).resolve().parent.parent
    candidates = [
        root / "target" / "x86_64-unknown-linux-musl" / "release" / "APex",
        root / "target" / "release" / "APex",
        root / "target" / "release" / "APex.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the APexShell .deb")
    parser.add_argument("--binary", type=pathlib.Path, default=None)
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("dist"))
    parser.add_argument("--arch", default="amd64")
    args = parser.parse_args()
    binary = args.binary or default_binary()
    if not binary.is_file():
        parser.error(f"binary not found: {binary} (build it first, or pass --binary)")
    build(binary, args.out, args.arch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
