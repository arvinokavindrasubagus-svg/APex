# APex documentation

APex is a Windows command-line environment for authorized security testing, diagnostics, and system intelligence. This folder contains the project documentation.

## Start here

| If you want to… | Read |
| --- | --- |
| Install APex and learn the prompt | [Getting started](getting-started.md) |
| Look up one command | [Command reference](COMMANDS.md) |
| Understand how the code is organized | [Architecture](ARCHITECTURE.md) |
| Know what is in scope and how data is handled | [Security and privacy](SECURITY.md) |
| Build, test, or package a release | [Building](BUILDING.md) |

Also see the [README](../README.md) for the project overview, and [CONTRIBUTING](../CONTRIBUTING.md) for contribution guidelines.

## Project at a glance

| Field | Value |
| --- | --- |
| Name | APex |
| Tagline | The APex of shells |
| Version | 0.0.1 |
| Platform | Windows 10 / 11, x64 |
| Language | Rust, edition 2024 |
| External dependencies | None |
| Commands | 224 registered names |
| Modules | 19 command categories |
| Distribution | `APexSetup.exe` (per-user installer) and `APexPortable.exe` (portable) |
| License | MIT |

## The ideas behind APex

1. **One binary, no runtime.** APex is a native Windows executable with no external crates and no installer runtime. The release build is self-contained.
2. **A shell, not a menu.** APex gives you a real prompt with framed input, history, aliases, completion, and multi-line editing, then stays out of the way.
3. **Read-only by default.** Inventory, diagnostics, and audits are the core. Commands that would be harmful or require consent are either absent or gated by explicit checks.
4. **Local-first state.** Users, configuration, sessions, history, logs, and reports live in one data directory you control.
5. **Explicit access tiers.** `user`, `admin`, and `kernel` describe what APex itself allows. Windows and the law still bound everything.

## Scope in one paragraph

APex is for systems you own or have explicit permission to assess. It does not create payloads, steal credentials, spread through USB devices, or scan the public internet for vulnerable targets. The `device` command is read-only and refuses `--crack`, `--control`, and `--pair`. `authscan` requires an exact `--authorized` host and refuses private or loopback addresses by default. `remotehost` is consent-gated, view-only, and interactive-console only. Read [Security and privacy](SECURITY.md) for the full boundary.

## Repository map

```text
APex/
├── Cargo.toml              main crate manifest
├── Cargo.lock              lockfile (no external packages)
├── build.rs                Win32 icon resource embedder
├── assets/
│   └── cmd.ico             CMD-style icon used by the shell and installer
├── src/
│   ├── main.rs             entry point, CLI flags, sign-in menu, session loop
│   ├── shell.rs            shell state, command registry, prompt editor, dispatch
│   ├── console.rs          minimal Win32 console bindings
│   ├── state.rs            users, configuration, sessions, locks, history
│   ├── crypto.rs           SHA-256, SHA-1, MD5, base64, password hashing
│   ├── json.rs             JSON parser and writer
│   ├── regex.rs            regular expression engine
│   ├── convert.rs          file type conversion
│   ├── ports.rs            Ports command (discovery, setup, messaging)
│   ├── remote.rs           remotehost view-only support
│   ├── tools.rs            Brute-Force, Subdomain, seclists
│   ├── util.rs             paths, processes, time, file helpers
│   ├── elevate.rs          UAC relaunch and handoff
│   └── commands/           19 modules of command implementations
├── installer/              APexSetup per-user installer crate
├── scripts/
│   └── build-dist.ps1      test, build release, build installer, print hashes
├── docs/                   this documentation
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                 MIT
└── README.md
```

The local website is maintained separately and is not part of this repository.
