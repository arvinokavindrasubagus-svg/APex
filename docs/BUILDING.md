# Building APex

APex builds on Windows and Linux with Rust stable and no external crates. On Windows there are two artifacts:

| Artifact | Source | Result |
| --- | --- | --- |
| Shell | root crate (`Cargo.toml`) | `target\release\APex.exe` |
| Per-user installer | `installer\Cargo.toml` | `target\installer\release\APexSetup.exe` |

The installer embeds `target\release\APex.exe` at compile time, so always build the shell first. On Linux, the shell is packaged into `APexShell_0.0.1_amd64.deb` instead.

## Prerequisites

- Windows 10 or Windows 11 (x64), or Linux (x64).
- Rust stable with edition 2024 support (Rust 1.85 or newer; this release was built with Rust 1.100.1).
- The MSVC linker and Windows SDK on Windows, or gcc/clang on Linux.
- PowerShell 5.1 or later for the Windows build script and runtime checks.

No external crates are downloaded. `Cargo.lock` lists only the two workspace packages.

## Build the shell

```powershell
cargo test
cargo build --release
```

The binary is written to `target\release\APex.exe`. For a quick run:

```powershell
.\target\release\APex.exe --version
.\target\release\APex.exe
```

Pass `--no-elevate` if you want to test the sign-in flow without a UAC relaunch, or set `APEX_HOME` to a temporary directory so tests do not touch your normal APex data:

```powershell
$env:APEX_HOME = Join-Path $env:TEMP "APexBuildTest"
.\target\release\APex.exe --no-elevate
```

## Build the installer

```powershell
cargo build --release --manifest-path installer\Cargo.toml --target-dir target\installer
```

`installer\build.rs` includes the root `build.rs`, so the setup executable gets the same CMD icon resource. The installer reads `..\target\release\APex.exe` relative to `installer\` and embeds it.

## Build both distribution artifacts

Use the script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-dist.ps1
```

The script:

1. Runs `cargo test` unless `-SkipTests` is passed.
2. Runs `cargo build --release`.
3. Builds the installer with `--target-dir target\installer`.
4. Copies the artifacts to `dist\APexPortable.exe` and `dist\APexSetup.exe`.
5. Prints each artifact's size and lower-case SHA-256.

Options:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-dist.ps1 -SkipTests
```

Run it from any directory; it resolves the repository root from its own location.

## Build for Linux

APex builds on Linux with the same crate. Use a static musl target for a binary that runs on any distribution:

```bash
rustup target add x86_64-unknown-linux-musl
cargo test
cargo build --release --target x86_64-unknown-linux-musl
```

The binary is `target/x86_64-unknown-linux-musl/release/APex`. A plain `cargo build --release` also works when a C linker (gcc or clang) is installed.

You can also cross-compile from Windows: install the musl target (`rustup target add x86_64-unknown-linux-musl`) and point Cargo at the bundled LLVM linker:

```powershell
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-msvc\lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe"
cargo build --release --target x86_64-unknown-linux-musl
```

Then build the Debian package and apt repository:

```bash
python3 packaging/build-deb.py
python3 packaging/make-apt-repo.py dist/apt dist/APexShell_0.0.1_amd64.deb
```

or run everything with `scripts/build-linux.sh`. The packaging scripts need only Python 3; they write the `.deb` themselves (ar + tar.gz) with fixed timestamps and root ownership, so no `dpkg-deb` or `fakeroot` is required. See [LINUX.md](LINUX.md).

## Reproducible builds and path hygiene

By default, Rust records source file paths in panic-location strings. On a developer machine those paths can include the local user profile. To keep local usernames and paths out of release binaries, set `RUSTFLAGS` with `--remap-path-prefix` before building:

```powershell
$root = (Get-Location).Path
$env:RUSTFLAGS = @(
    "--remap-path-prefix=$env:USERPROFILE=C:\dev"
    "--remap-path-prefix=$env:USERPROFILE\.rustup=C:\rust"
    "--remap-path-prefix=$root=."
) -join " "
cargo test
cargo build --release
cargo build --release --manifest-path installer\Cargo.toml --target-dir target\installer
```

The resulting binaries keep relative project paths and standard-library file names, but no local account name. Rebuild both artifacts with the same flags so the installer embeds the remapped shell. Order matters: when several prefixes match, the last matching remapping wins, so list the more specific `.rustup` prefix after the profile prefix.

Changing `RUSTFLAGS` changes the binary hash. The release hashes published in the README and docs correspond to the remapped build produced from the source in this repository.

## Verify a build

```powershell
$hash = (Get-FileHash .\dist\APexSetup.exe -Algorithm SHA256).Hash.ToLower()
$hash
```

On Linux: `sha256sum dist/apt/APexShell_0.0.1_amd64.deb`.

Inside the shell:

```text
APex selftest
configtest
compatcheck
APex integrity
APex environment --paths
```

Expected on a healthy installation:

- `cargo test`: 46 passed, 0 failed (41 on Linux; the five Win32 key-decoder tests are Windows-only).
- `APex selftest`: 15 passed, 0 failed.
- `configtest`: 5 passed, 0 warnings, 0 failed.
- `compatcheck`: 8 passed, 0 failed; one warning about the bundled SecLists is normal on a fresh data directory until `selftest` or `seclists` seeds them.

`APex selftest` checks data-directory writability, JSON parsing, SHA-256/SHA-1/MD5/base64 vectors, configuration, user database, directory layout, history, command registry count and uniqueness, metadata completeness, absence of privilege-escalation verbs, and PowerShell availability (Windows only).

## Updating published hashes

When a release artifact changes:

1. Rebuild with `scripts\build-dist.ps1` (Windows) or `scripts/build-linux.sh` (Linux) and note the new sizes and SHA-256 values.
2. Update the hash tables in:
   - `README.md` (Install section)
   - `docs/getting-started.md` (Download and verify section)
   - `docs/LINUX.md` (Current package section) for the `.deb`
3. Upload the new assets to the GitHub release.
4. Do not update hashes without uploading matching assets, and do not upload assets without updating the hashes.

There is no hosted website for APex. Release assets on GitHub are the distribution channel.

## Updating the command reference

`docs/COMMANDS.md` is generated from the shell's `commands` output. If you add, remove, or rename commands, update:

1. `docs/COMMANDS.md` (module counts and tables).
2. The module table and totals in `README.md` and `docs/index.md`.
3. `APex selftest` expectations if the command count threshold or registry checks are affected.

Keep the counts at 224 commands across 19 modules unless the registry actually changes.

## Code style and constraints

- Rust edition 2024; Windows-first APIs with `cfg` fallbacks for Linux; no external crates in either crate.
- No comments in source files: keep code and identifiers self-explanatory, and put explanations in these docs.
- Keep the prompt frame contract: top line `┌───<cwd>───┤`, input line `├<input>`, bottom line `╰── v0.0.1 ──┤`.
- Never add privilege-escalation verbs or an "Access granted" banner.
- Do not add payload generation, credential theft, USB malware, or internet-wide scanning features.
