#!/bin/sh
set -e
cd "$(dirname "$0")/.."

cargo test

MUSL=x86_64-unknown-linux-musl
if rustup target list --installed 2>/dev/null | grep -qx "$MUSL"; then
  cargo build --release --target "$MUSL"
else
  cargo build --release
fi

python3 packaging/build-deb.py
python3 packaging/make-apt-repo.py dist/apt dist/APexShell_0.0.1_amd64.deb
