# APex

**The APex of shells** — a focused command-line environment for authorized security testing, diagnostics, and system intelligence. One native binary, one prompt, 224 registered commands across 19 modules, and zero external crates. Built for Windows, with a Linux port.

APex is open source under the [MIT License](LICENSE).

## Contents

- [What is APex](#what-is-apex)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [The prompt](#the-prompt)
- [Access levels](#access-levels)
- [Command modules](#command-modules)
- [Example workflows](#example-workflows)
- [Where data lives](#where-data-lives)
- [Build from source](#build-from-source)
- [Documentation](#documentation)
- [Scope and authorized use](#scope-and-authorized-use)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## What is APex?

APex is a self-contained shell and toolkit for Windows 10 and Windows 11 (x64), and it also builds and runs on Linux. It combines an interactive console prompt with a registry of small, focused commands for inspecting a host, auditing configuration, and validating systems you own or are authorized to assess.

Highlights:

- **Native executable** written in Rust (edition 2024) with no runtime and no third-party crates.
- **A real prompt** with a framed editor, multi-line input, cursor editing, command history, aliases, and typo suggestions.
- **224 registered commands** grouped into 19 modules, from `sysinfo` and `devreport` to `authscan` and `remotehost`.
- **Local-first state** stored as plain JSON and logs in a data directory you choose.
- **Explicit access levels** (`user`, `admin`, `kernel`) and UAC-aware relaunch for elevated sessions on Windows.
- **Two Windows builds from one binary**: a per-user installer and a portable executable, plus a Debian package for Linux.

APex is a diagnostic and assessment tool. It does not create payloads, steal credentials, or scan the public internet. See [Scope and authorized use](#scope-and-authorized-use).

## Requirements

| Item | Requirement |
| --- | --- |
| Operating system | Windows 10 or Windows 11 (x64) for full functionality; Linux for the port |
| PowerShell | Windows PowerShell 5.1 on `PATH` for Windows audits that call built-in cmdlets |
| Privileges | Standard user for most commands; administrator rights for protected checks |
| Build tools | Rust stable with edition 2024 support, plus the MSVC linker on Windows or gcc/clang on Linux (source builds only) |

On Linux, the shell and all commands implemented in Rust work. Windows-dependent
commands (PowerShell, registry, WMI, Win32 console) print `This command requires
Windows.` See [docs/LINUX.md](docs/LINUX.md) for the full list.

## Install

### From GitHub Releases

Download the latest builds from the [Releases page](https://github.com/arvinokavindrasubagus-svg/APex/releases).

| File | Size | SHA-256 |
| --- | --- | --- |
| `APexSetup.exe` | 3,147,264 bytes | `b6b05c31785b6780a7294f2eb925c5474ca4b51c266d7381961ece7ab3b94ea3` |
| `APexPortable.exe` | 2,853,376 bytes | `a312d376b2edafa9ea87a976757dacf4c7c746a4bb15495a3f3f9a40f28829f3` |

Verify a download before running it:

```powershell
Get-FileHash .\APexSetup.exe -Algorithm SHA256
```

**Installer** — `APexSetup.exe` copies APex to `%LOCALAPPDATA%\Programs\APex\APex.exe` and adds that folder to your user `PATH`. Open a new terminal and run `APex`.

**Portable** — `APexPortable.exe` keeps its data in an `APexData` folder next to the executable when that folder is writable. When it is not, it falls back to the standard data directory.

### Linux (Debian package)

The Linux build is packaged as `APexShell_0.0.1_amd64.deb`:

| File | Size | SHA-256 |
| --- | --- | --- |
| `APexShell_0.0.1_amd64.deb` | 1,126,060 bytes | `4a0cc2f15411a52a0fc6288d8e9c7c98cedc0d98a48ab03dd52788954ca363f4` |

Add the APex apt repository and install it:

```bash
sudo tee /etc/apt/sources.list.d/apex.sources >/dev/null <<'EOF'
deb [trusted=yes] file:/path/to/apt-repo ./
EOF
sudo apt update
sudo apt install apexshell
```

apt package names are lower case, so the package is `apexshell` (`apt install APexShell` does not resolve). You can also install the file directly with `sudo apt install ./APexShell_0.0.1_amd64.deb`. The package installs `/usr/bin/APex` (with an `/usr/bin/apex` symlink) and removes cleanly with `sudo apt remove apexshell`.

To build the package and the repository from source:

```bash
scripts/build-linux.sh
```

See [docs/LINUX.md](docs/LINUX.md) for Linux support details.

### From source

```powershell
cargo test
cargo build --release
.\target\release\APex.exe
```

On Linux use `./target/release/APex`. See [docs/BUILDING.md](docs/BUILDING.md) for the installer build, path remapping, and release packaging.

## Quick start

Run `APex`. The sign-in menu appears:

```text
    ╭──────────────╮
    │     APex     │
    ├──────────────┤
    │    v0.0.1    │
    ├──────────────┤
    │ 1. Log in    │
    │ 2. New user  │
    │ 3. Exit      │
    ╰──────────────╯
Select:
```

Choose `1` and sign in with the built-in kernel operator account to get full access on first run:

| Username | Password | Access |
| --- | --- | --- |
| `APex` | `APexAdministrator789753987951` | kernel |

The built-in account is restored automatically on every load and cannot be deleted, locked, or demoted. If you prefer a named account, choose `2` at the menu, or create one from an admin or kernel session with `adduser <username> <password> [user|admin]`.

Once signed in, the prompt shows the working directory, your input, and the version:

```text
┌───C:\APex───┤
├sysinfo
╰── v0.0.1 ──┤
```

Useful first commands:

| Command | What it does |
| --- | --- |
| `help` | List categories and counts |
| `help <command>` | Show usage, aliases, category, and access level |
| `search <term>` | Find commands by name or description |
| `APex modules` | Show the 19 command categories with counts |
| `APex selftest` | Run 15 built-in component checks |
| `APex Device --type --printer --list` | List connected printers without changing anything |
| `configtest` | Validate configuration files |
| `compatcheck` | Check host compatibility with the current build |
| `exit` / `logout` | Close the shell session and return to the sign-in menu |

The full command reference is in [docs/COMMANDS.md](docs/COMMANDS.md).

## The prompt

The interactive console draws every command in a three-line frame:

- The top line shows the current working directory.
- The middle line holds your input and cursor.
- The bottom line shows the version.

Press `Enter` to submit. Press `Shift+Enter`, `Ctrl+Enter`, or `Alt+Enter` to insert a newline inside the frame, or end a line with `\` (or leave a quote open) to continue the command. Arrow keys move through the current input and multi-line frame, `Home` / `End` jump within the line, `Esc` clears the frame, and `Ctrl+C` cancels the line. Command history is saved to `history.txt` and shown with `history`.

Piped or redirected sessions fall back to line-based input. Elevation prompts never appear for piped sessions.

## Access levels

APex has three local access tiers:

| Level | Meaning |
| --- | --- |
| `user` | Read-only inventory, local analysis, and commands that do not need administrator rights |
| `admin` | Checks and operations that benefit from an elevated Windows token |
| `kernel` | The built-in APex operator account; highest APex tier, still bounded by the Windows token and the law |

When you sign in with an admin or kernel account from an interactive console, APex closes the original window and relaunches itself elevated in the same position and size after the UAC prompt. Pass `--no-elevate` or set `APEX_NO_ELEVATE=1` to stay in the current process, or use `--no-elevate` for scripts and automation.

APex does not register or accept `sudo`, `su`, `runas`, `elevate`, or `doas`.

Access levels are local to APex. They are not a replacement for Windows account security and do not grant rights beyond the token APex runs under.

## Command modules

| Module | Commands | Representative commands |
| --- | ---: | --- |
| APex Extensions | 14 | `APex`, `workspace`, `selftest`, `remotehost` |
| Command Management | 13 | `help`, `search`, `alias`, `commands` |
| Conversion | 1 | `Convert` |
| Developer Tools | 19 | `jsonfmt`, `hexview`, `regex`, `uuid` |
| Diagnostics | 21 | `devinfo`, `sysreport`, `devreport` |
| External Tools | 1 | `seclists` |
| File Management | 10 | `filetree`, `findfile`, `dirsize` |
| File Operations | 10 | `fileinfo`, `textsearch`, `filetype` |
| Network Diagnostics | 10 | `netinfo`, `dnscheck`, `tlscheck` |
| Network Testing | 10 | `scanports`, `bannergrab`, `headercheck` |
| Ports | 1 | `Ports` |
| Security Auditing | 9 | `hashfile`, `sigcheck`, `vulnreport` |
| Security Hardening | 34 | `firewallstatus`, `bitlockerstatus`, `lsaprotect` |
| Shell Session | 2 | `exit`, `logout` |
| System Intelligence | 11 | `sysinfo`, `procview`, `device` |
| Testing & Validation | 10 | `configtest`, `compatcheck`, `sandboxcheck` |
| Threat Hunting | 20 | `iocscan`, `prefetchview`, `amcacheview` |
| User Management | 19 | `whoami`, `userinfo`, `adduser` |
| Web Security | 9 | `secheaders`, `cspaudit`, `authscan` |
| **Total** | **224** | |

Run `APex modules` inside the shell for the authoritative list with counts.

## Example workflows

### Inventory connected devices

```text
APex Device --type --printer --list
```

`device` (alias `devices`) is a read-only inventory. Filters accept class names such as `printer`, `audio`, `bluetooth`, or `battery`; `--all` includes devices that are not currently present. `--crack`, `--control`, and `--pair` are intentionally not implemented and are refused.

### Build a local device report

```text
devreport --type printer --save
devreport --type audio --events --json
```

`devreport` collects present devices, problem devices, printer queues, storage health, battery state, and optionally Kernel-PnP events into one read-only report. Use `--out <file>` to choose a path or `--json` for structured output.

### Check one authorized web host

```text
authscan https://example.com --authorized example.com
```

`authscan` sends plain `GET` requests to a small set of paths on one origin. `--authorized <host>` must exactly match the origin host, the URL cannot be a private or loopback address by default, redirects are not followed, and only the origin's paths are requested. Use `--paths <file>`, `--max <n>`, `--delay <ms>`, `--all-status`, `--json`, or `--out <file>` to tune the run.

### View-only remote support with consent

```text
remotehost --host --bind 192.168.1.20
remotehost 192.168.1.20 --session 123456
```

`remotehost` is consent-gated, view-only support for someone who asked for help. The host runs `remotehost --host`, receives a six-digit one-time code, and must type `ALLOW` locally before any screen data is sent. The viewer can send only `BYE`; there is no keyboard, mouse, or command channel. Either side ends with `ESC`, five bad attempts close the listener, and the code dies with the session.

Traffic is plain TCP and is not encrypted. Use it only on a trusted network or over a VPN, and clear sensitive content before approving. `remotehost` requires an interactive console.

### Validate the installation

```text
APex selftest
configtest
compatcheck
```

`APex selftest` runs component checks (JSON parser, hashes, encodings, data directory, registry metadata, and command uniqueness). `configtest` validates configuration files, and `compatcheck` checks host compatibility.

## Where data lives

APex chooses its data directory in this order:

1. `--apex-home <dir>` passed on the command line.
2. The `APEX_HOME` environment variable.
3. `APexData` beside `APexPortable.exe` when the executable has the portable name and the folder is writable.
4. `%LOCALAPPDATA%\APex`.
5. A per-user temporary fallback.

The data directory holds users, configuration, sessions, history, logs, workspaces, plugins, and generated reports. Files are created on demand; logs include an access log and an activity log. See [docs/SECURITY.md](docs/SECURITY.md) for the privacy details.

## Build from source

```powershell
cargo test
cargo build --release
```

The release binary is `target\release\APex.exe`. The per-user installer lives in `installer\Cargo.toml` and embeds `target\release\APex.exe` at compile time, so build the main binary first:

```powershell
cargo build --release --manifest-path installer\Cargo.toml --target-dir target\installer
```

Or build both distribution artifacts and print their SHA-256 hashes:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-dist.ps1
```

See [docs/BUILDING.md](docs/BUILDING.md) for prerequisite details, path remapping for reproducible builds, and testing.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/index.md](docs/index.md) | Documentation map and project at a glance |
| [docs/getting-started.md](docs/getting-started.md) | Install, verify, sign in, prompt, access levels, elevation, data directory |
| [docs/LINUX.md](docs/LINUX.md) | Linux support, apt repository and Debian package, what works and what does not |
| [docs/COMMANDS.md](docs/COMMANDS.md) | All 224 commands by module with descriptions and access levels |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Source layout, command registry, shell loop, state, elevation, remote support, tests |
| [docs/SECURITY.md](docs/SECURITY.md) | Authorized-use boundary, safety design, privacy, reporting |
| [docs/BUILDING.md](docs/BUILDING.md) | Build prerequisites, installer build, reproducible builds, verification |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution guidelines and scope |
| [SECURITY.md](SECURITY.md) | Security policy and vulnerability reporting |

## Scope and authorized use

APex is intended for authorized security testing, education, diagnostics, and legitimate research on systems you own or have explicit permission to assess.

- Only test systems you own or have written permission to assess.
- Unauthorized access, disruption, or data collection is prohibited and is not the project's responsibility.
- Users are responsible for complying with applicable laws.

The following are intentionally out of scope and are not implemented: payload creation (reverse shells, spyware, ransomware, cookie stealers, USB malware) and internet-wide scanning for vulnerable devices. See [docs/SECURITY.md](docs/SECURITY.md) for the full boundary.

## Contributing

Contributions, suggestions, and bug reports are welcome. Open an issue to discuss improvements, or read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines. Keep changes Windows-only, keep the crate free of external dependencies, and add tests for new commands.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not open a public issue for a security problem.

## License

MIT License. See [LICENSE](LICENSE).

© 2026 APex
