#!/usr/bin/env python3
"""Builds a flat apt repository from APexShell .deb files.

The repository is a directory with the packages and a Packages index, which
apt can consume from a local folder or any static web server:

    python packaging/make-apt-repo.py dist/apt dist/APexShell_0.0.1_amd64.deb
    sudo add-apt-repository "deb [trusted=yes] file:/path/to/dist/apt ./"
    sudo apt update
    sudo apt install apexshell

apt package names are lower case, so the package is installed as "apexshell".
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import pathlib
import shutil
import sys
import tarfile

FIELDS = ["Package", "Version", "Architecture", "Maintainer", "Installed-Size", "Section", "Priority", "Depends", "Description"]


def read_member(path: pathlib.Path, wanted: str) -> bytes | None:
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise SystemExit(f"not a .deb archive: {path}")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos : pos + 60]
        name = header[0:16].decode("ascii", "replace").strip()
        size = int(header[48:58].decode("ascii").strip())
        body = data[pos + 60 : pos + 60 + size]
        if name.rstrip("/") == wanted:
            return body
        pos += 60 + size + (size % 2)
    return None


def control_of(path: pathlib.Path) -> dict[str, str]:
    body = read_member(path, "control.tar.gz")
    if body is None:
        raise SystemExit(f"no control archive in {path}")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        for member in tar.getmembers():
            if member.name.lstrip("./") == "control":
                text = tar.extractfile(member).read().decode("utf-8")
                break
        else:
            raise SystemExit(f"no control file in {path}")
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line.startswith(" ") and key:
            fields[key] += "\n" + line
        elif ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    return fields


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a flat apt repository")
    parser.add_argument("repo", type=pathlib.Path, help="output repository directory")
    parser.add_argument("debs", nargs="+", type=pathlib.Path)
    args = parser.parse_args()

    args.repo.mkdir(parents=True, exist_ok=True)
    entries = []
    for deb in args.debs:
        deb = deb.resolve()
        if not deb.is_file():
            parser.error(f"missing package: {deb}")
        fields = control_of(deb)
        target = args.repo / deb.name
        if not target.exists() or target.read_bytes() != deb.read_bytes():
            shutil.copyfile(deb, target)
        data = deb.read_bytes()
        lines = [f"{key}: {fields[key]}" for key in FIELDS if key in fields]
        lines.append(f"Filename: ./{deb.name}")
        lines.append(f"Size: {len(data)}")
        lines.append(f"MD5sum: {hashlib.md5(data).hexdigest()}")
        lines.append(f"SHA256: {hashlib.sha256(data).hexdigest()}")
        entries.append("\n".join(lines) + "\n")

    packages = "\n".join(entries).encode("utf-8")
    (args.repo / "Packages").write_bytes(packages)
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(packages)
    (args.repo / "Packages.gz").write_bytes(buf.getvalue())
    print(f"repository: {args.repo.resolve()}")
    print(f"packages:   {len(entries)}")
    print()
    print("Add it with:")
    print(f'  deb [trusted=yes] file:{args.repo.resolve()} ./')
    print("then: sudo apt update && sudo apt install apexshell")
    return 0


if __name__ == "__main__":
    sys.exit(main())
