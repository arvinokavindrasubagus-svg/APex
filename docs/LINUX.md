# APex on Linux

APex is a Windows-first shell, but the core builds and runs on Linux. This page
explains what works, what does not, and how to install it as a Debian package.

## What works

The shell itself is fully functional on Linux:

- Sign-in menu, local APex accounts (`user.json`), access levels, locks.
- The framed prompt with line input, multi-line continuation (trailing `\` or an
  open quote), history, aliases, and command suggestions.
- `help`, `search`, `commands`, `modules`, `alias`, `history`, `completion`,
  `config`, `cd`, `pwd`, `clear`, `version`, `about`.
- APex extensions that do not depend on Windows: workspaces, profiles, plugins,
  sessions, logs, environment, recovery, `selftest`, `integrity`.
- File operations and developer tools implemented in Rust: `filetree`,
  `filehash`, `filecompare`, `dirsize`, `findlarge`, `findempty`, `dupecheck`,
  `textsearch`, `diffview`, `filesplit`, `filemerge`, `encode`, `decode`,
  `hashcrack`, `jwtview`, `uuid`, `genpass`, `timestamp`, `cronparse`, `regex`,
  `jsonfmt`, `jsoncheck`, `hexview`, `hexdiff`, `strview`, `logparse`, `bench`,
  `Convert`.
- Local threat hunting on files: `iocscan`, `suspiciousstrings`, `scriptscan`,
  `base64scan`, `urlscan`, `apikeyscan`, `entropycheck`, `doubleext`,
  `filetypecheck`, `hiddenscan` (dotfiles count as hidden), `recentfiles`,
  `executablescan`, `startupfolders` (XDG autostart), `tempfiles`.
- `Ports` port discovery and messaging, `Brute-Force`, `Subdomain`, `seclists`.
- `configtest`, `sandboxcheck`, `testenv`, and other checks that do not call
  Windows.

`APex selftest` reports 15 passed, 0 failed on Linux, and `compatcheck` reports
the Linux platform, architecture, and distribution name.

## What does not work

Commands that depend on Windows report:

```text
Error: This command requires Windows.
```

That covers System Intelligence, Network Diagnostics, Security Auditing,
Security Hardening, Web Security, Diagnostics, and the Windows portions of
Threat Hunting and Network Testing, which call Windows PowerShell, WMI, the
registry, or Windows tools.

Other platform notes:

- `remotehost` needs the Win32 console for screen capture and drawing, so it
  reports "requires an interactive console" on Linux.
- The raw-key prompt editor (cursor movement inside the frame) is Windows-only.
  On Linux the prompt reads lines; `pwd`, `cd`, history, and continuation still
  work.
- `APexSetup.exe` (the Windows installer) is not used on Linux; install the
  `.deb` instead.
- The Windows release artifacts are PE executables and do not run on Linux.

## Install with apt

### 1. Get the package

The Linux package is `APexShell_0.0.1_amd64.deb`. Download it from the
[Releases page](https://github.com/arvinokavindrasubagus-svg/APex/releases), or
build it from source (below).

### 2. Add the repository

The apt repository is a flat directory containing the `.deb`, `Packages`, and
`Packages.gz`. Add it with a sources file:

```bash
sudo tee /etc/apt/sources.list.d/apex.sources >/dev/null <<'EOF'
deb [trusted=yes] file:/path/to/apt-repo ./
EOF
sudo apt update
```

Replace `/path/to/apt-repo` with the folder that holds the package files. If you
host the folder on a web server, use its URL instead of `file:...`:

```text
deb [trusted=yes] https://example.com/apex ./
```

`[trusted=yes]` skips GPG signing for this small self-hosted repository. If you
distribute it widely, sign the repository with `apt-ftparchive` and `gpg`.

### 3. Install

```bash
sudo apt install apexshell
```

The package installs `/usr/bin/APex` and a `/usr/bin/apex` symlink.

apt matches package names case-sensitively, and Debian package names are lower
case. `sudo apt install APexShell` therefore does not resolve; use
`apexshell`. You can also install the file directly:

```bash
sudo apt install ./APexShell_0.0.1_amd64.deb
```

### 4. Run

```bash
APex
```

### 5. Remove

```bash
sudo apt remove apexshell
```

User data in `~/.local/share/APex` is kept. Delete it yourself if you want it
gone.

## Build from source

Requirements: Rust stable with edition 2024 support and a C linker (`gcc` or
`clang`).

```bash
cargo test
cargo build --release
./target/release/APex
```

For a static binary that runs on any distribution, use the musl target:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Then build the package and repository:

```bash
python3 packaging/build-deb.py --binary target/x86_64-unknown-linux-musl/release/APex
python3 packaging/make-apt-repo.py dist/apt dist/APexShell_0.0.1_amd64.deb
```

`scripts/build-linux.sh` does all of the above in one step.

The packaging scripts need only Python 3 and the APex binary; they write the
`.deb` themselves (ar + tar.gz) with fixed timestamps and root ownership, so the
result is reproducible and does not require `dpkg-deb` or `fakeroot`.

## Current package

| File | Size | SHA-256 |
| --- | --- | --- |
| `APexShell_0.0.1_amd64.deb` | 1,126,060 bytes | `4a0cc2f15411a52a0fc6288d8e9c7c98cedc0d98a48ab03dd52788954ca363f4` |

## Data directory

APex uses the same lookup as on Windows, in order:

1. `--apex-home <dir>`
2. `APEX_HOME`
3. `APexData` beside a portable executable named `APexPortable`
4. `$LOCALAPPDATA/APex` (normally unset on Linux)
5. `$XDG_DATA_HOME/APex`
6. `~/.local/share/APex`
7. A temporary fallback
