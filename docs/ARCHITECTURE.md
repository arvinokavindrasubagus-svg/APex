# Architecture

APex is a single Rust crate with a small installer crate. There are no third-party dependencies. This page explains how the pieces fit together so you can change them safely.

## Source layout

```text
src/
├── main.rs          entry point, CLI flags, sign-in menu, elevation hook, session loop
├── shell.rs         Shell state, registry types, tokenizer, dispatch, prompt frame
├── console.rs       Win32 console bindings and key decoding for the frame editor
├── console_unix.rs  line-input fallback for Linux (no raw console editor)
├── state.rs         users, configuration, sessions, locks, history
├── crypto.rs        SHA-256, SHA-1, MD5, base64, random values, password hashing
├── json.rs          JSON parser and writer
├── regex.rs         regular expression engine
├── convert.rs       Convert command
├── ports.rs         Ports command
├── remote.rs        remotehost protocol and commands
├── tools.rs         Brute-Force, Subdomain, seclists
├── util.rs          data directory, path helpers, processes, time, logging
├── elevate.rs       UAC relaunch, handoff tokens, window geometry
└── commands/
    ├── mod.rs       CommandSpec, registry assembly, shared argument helpers
    ├── apex.rs      APex subcommands, workspaces, profiles, plugins, sessions, logs, …
    ├── dev.rs       Developer Tools
    ├── devreport.rs devreport
    ├── diagnostics.rs Diagnostics
    ├── files.rs     File Operations and File Management
    ├── hardening.rs Security Hardening audits
    ├── mgmt.rs      Command Management and Shell Session
    ├── network.rs   Network Diagnostics and Network Testing
    ├── security.rs  Security Auditing
    ├── system.rs    System Intelligence
    ├── testing.rs   Testing & Validation
    ├── threat.rs    Threat Hunting
    ├── users.rs     User Management
    └── websec.rs    Web Security and authscan
```

Supporting pieces:

| Path | Role |
| --- | --- |
| `build.rs` | Reads `assets/cmd.ico`, writes a Win32 `.res` file in pure Rust, and links it so APex shows the CMD icon |
| `installer/` | Separate crate that embeds `target/release/APex.exe` and installs it per user |
| `scripts/build-dist.ps1` | Runs tests, builds both release artifacts, prints sizes and SHA-256 hashes |
| `assets/cmd.ico` | Icon resource used by the shell and installer |

## Entry point and session loop

`main.rs` does the following:

1. Parses `--apex-home`, `--window`, `--handoff`, `--version`, `--help`, and `--no-elevate`.
2. Initializes the data directory (`util::init_dirs`).
3. If launched through an elevation handoff, claims the single-use token and continues as that user.
4. Otherwise shows the sign-in menu (`1. Log in`, `2. New user`, `3. Exit`).
5. After a successful login, checks `elevate::should_elevate`. If the account is `admin` or `kernel`, the session is interactive, the process is not already elevated, and suppression flags are absent, APex creates a handoff token and relaunches itself elevated with the same window geometry.
6. Starts a session record and enters `shell::run_shell`.
7. `exit`, `logout`, or end of input return to the sign-in menu loop.

## Command registry

Every command is a `CommandSpec` built with `commands::cmd`:

```rust
pub struct CommandSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub usage: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub access: Access,
    pub handler: fn(&mut Shell, &[String]) -> Result<(), String>,
}
```

`commands::registry()` builds the registry once with `OnceLock` and concatenates the lists returned by each module. `commands::lookup(name)` matches names and aliases case-insensitively.

Module load order in `commands/mod.rs`:

1. `system` — System Intelligence
2. `network` — Network Diagnostics, Network Testing
3. `security` — Security Auditing
4. `hardening` — Security Hardening
5. `threat` — Threat Hunting
6. `websec` — Web Security
7. `apex` — APex Extensions and subcommand routing
8. `remote` — `remotehost`
9. `tools` — `Brute-Force`, `Subdomain`, `seclists`
10. `testing` — Testing & Validation
11. `users` — User Management
12. `dev` — Developer Tools
13. `files` — File Operations, File Management
14. `diagnostics` — Diagnostics
15. `mgmt` — Command Management, Shell Session
16. `convert` — Conversion
17. `ports` — Ports

`APex modules` groups the registry by `category` and reports 19 modules and 224 registered commands.

### Adding a command

1. Add a `cmd(...)` entry in the appropriate module's `commands()` function.
2. Implement the handler with the signature `fn(&mut Shell, &[String]) -> Result<(), String>`.
3. Use the shared helpers in `commands/mod.rs` for flags and positional arguments.
4. Add a unit test for any parsing or logic that can be tested without touching the host.
5. Update the command counts in the README and docs if the registry size changes, and rebuild the release artifacts and hashes.

Constraints enforced by tests and conventions:

- No external crates.
- Windows-only code and APIs.
- No privilege-escalation verbs (`sudo`, `su`, `runas`, `elevate`, `doas`).
- Command names, aliases, usage, categories, and descriptions must all be populated; names must be unique.
- Destructive or sensitive actions must require an explicit flag or confirmation.

## Shell pipeline

`shell::execute_line` processes each line:

1. Trim and record history (`history.txt`).
2. Expand aliases from `config.json`.
3. Tokenize with Windows-friendly rules: backslashes are literal, single and double quotes group arguments.
4. Look up the command. Unknown names show suggestions when completion is enabled; blocked elevation names get a specific refusal.
5. Enforce the access level (`shell.access < cmd.access` → `Access denied.`).
6. Run the handler, printing `Error: …` on `Err`.
7. Write a trace entry on errors and an activity entry when command logging is enabled.

The prompt editor in `shell.rs` and `console.rs` is only used when both stdin and stdout are attached to a console. It renders the three-line frame, supports cursor movement, insertion, deletion, multi-line input, `Esc` to clear, `Ctrl+C` to cancel, and `Ctrl+Z` for end of input. Piped or redirected sessions call `read_command_piped`, which reads lines and supports trailing backslash and open-quote continuation.

## State and persistence

All persistent state lives under the resolved data directory.

| File or folder | Written by | Contents |
| --- | --- | --- |
| `user.json` | `state.rs` | Local accounts: username, salt, password hash, iteration count, role, creation time, built-in flag |
| `config.json` | `state.rs` | Completion flag, command logging flag, default port, seclists directory, aliases, last workspace |
| `locks.json` | `state.rs` | Locked usernames |
| `history.txt` | `state.rs` | Command history |
| `sessions.json` | `state.rs` | Started sessions |
| `logs/access.log` | `util.rs` | Login successes and failures |
| `logs/APex.log` | `util.rs` | Activity log, including executed commands when enabled and session start/end |
| `logs/trace.log` | `util.rs` | Errors and refused actions |
| `handoff/` | `elevate.rs` | Short-lived single-use elevation tokens |
| `workspaces/`, `profiles/`, `plugins/`, `recovery/`, `integrity/`, `reports/`, `ports/`, `tmp/`, `seclists/` | Various commands | Data for APex extensions and tools |

Writes that replace structured files use a temporary file and rename where practical. JSON is pretty-printed with a small deterministic writer.

### Users and access

`Access` is an ordered enum: `User < Admin < Kernel`. The built-in account (`APex`) is created and validated on every load, hidden from non-admin listings, and cannot be modified or removed. Named accounts use a random salt and a password hash iterated 4,096 times. Minimum password length is 6 characters.

Access levels gate APex commands only. Every action still runs under the Windows token APex was started with.

### Elevation handoff

When APex relaunches elevated it:

1. Generates a 64-character hex nonce and writes `handoff/<nonce>.json` with the username and a 120-second expiry.
2. Starts a new process through `ShellExecuteW` with the `runas` verb, passing `--handoff <nonce> --apex-home <dir>` and optional window geometry.
3. The elevated process claims the token once (deleting the file immediately) and discards expired or old tokens.

Passwords are never placed on the command line. If the user cancels UAC, the unclaimed token is discarded and the current process continues without elevation.

## Platform port

APex targets Windows and keeps a Linux port of the same crate:

- `main.rs` selects `console.rs` on Windows and `console_unix.rs` on other platforms. The Unix console always returns `None`, so `shell::read_command` uses the line-based prompt.
- `util::capture` applies `CREATE_NO_WINDOW` only on Windows (`util::hide_window`).
- `util::powershell` returns `This command requires Windows.` on non-Windows targets, so every Windows audit fails with one clear message instead of a missing-program error.
- `elevate.rs` keeps the handoff-token logic cross-platform and substitutes no-op window functions on Unix; `is_elevated` reads the effective UID from `/proc/self/status` on Linux.
- `ports.rs` runs `cmd /C` on Windows and `sh -c` on Unix for the Fire command channel.
- `build.rs` skips the Win32 icon resource unless the target OS is Windows.

Packaging lives in `packaging/`: `build-deb.py` writes `APexShell_0.0.1_amd64.deb` and `make-apt-repo.py` writes a flat apt repository. See [LINUX.md](LINUX.md).

## remotehost

`remote.rs` implements consent-gated, view-only support over plain TCP:

- The host runs `remotehost --host`, binds a listener, and prints a six-digit one-time code.
- A viewer connects with the code. The host must still type `ALLOW` locally before the session starts.
- After consent, the host sends screen frames. The viewer can send only `BYE`.
- There is no keyboard, mouse, clipboard, file transfer, or command channel.
- Either side can end the session with `ESC`, and the code is invalidated when the session ends.
- Five bad attempts close the listener.
- The protocol is not encrypted and is intended for trusted networks or a VPN.

The handshake logic is separated from console drawing so unit tests can drive the host and viewer sides over local sockets.

## Built-in primitives

Because APex has no external crates, it carries its own implementations of:

- SHA-256, SHA-1, and MD5 (`crypto.rs`), verified against known test vectors.
- Base64 encoding and decoding.
- Random values for salts, nonces, and codes.
- JSON parsing and serialization (`json.rs`).
- A small regular expression engine (`regex.rs`) used by developer and audit tools.
- File type conversion (`convert.rs`).
- Win32 bindings for the console, UAC relaunch, registry PATH updates, and icon resources.

These are intentionally scoped to what APex needs. They are not a general-purpose cryptography or regex library, and the password hash is a local account convenience rather than a hardened password vault.

## Testing

Run the unit tests with:

```powershell
cargo test
```

The 46 unit tests cover the shell frame geometry, prompt buffer editing, and open-quote continuation; console key decoding; JSON round-trips and rejection; regex basics; elevation policy, handoff files, window geometry, and argument quoting; remotehost code generation, handshake consent and refusal paths, and frame parsing; authscan URL parsing, private-address detection, and status notes; cookie and URL helpers; threat-hunting IP classification, file magic, token masking, and script scanning; and devreport rendering.

In the shell, `APex selftest` runs 15 runtime checks; `configtest` validates configuration files; `compatcheck` reports host compatibility. See [BUILDING.md](BUILDING.md) for build and verification commands.
