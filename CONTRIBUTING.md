# Contributing to APex

Thank you for your interest in APex. Contributions, suggestions, and bug reports are welcome.

## Before you start

- Read the [README](README.md) and [docs/SECURITY.md](docs/SECURITY.md) so you understand the project's scope.
- Open an issue to discuss significant changes before writing code.
- For security vulnerabilities, do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Scope

APex is a Windows shell for authorized security testing, diagnostics, and system intelligence. Contributions must stay inside that scope.

Accepted areas include:

- Bug fixes and reliability improvements.
- New read-only inventory, diagnostics, and audit commands.
- Safer defaults, clearer output, and better tests.
- Documentation corrections and improvements.

Not accepted:

- Payload or malware creation, including reverse shells, spyware, ransomware, cookie stealers, and USB malware.
- Cracking, controlling, or pairing devices via `device`.
- Scanning the public internet for vulnerable devices.
- Privilege-escalation verbs or UAC bypasses.
- Hidden input or command channels in `remotehost`.
- Watermarks, tracking, telemetry, or hidden identifiers in code, builds, or documentation.
- Third-party crates or non-Windows platform support.

## Ground rules

- Rust edition 2024, Windows-first with `cfg` fallbacks for Linux, no external crates.
- No comments in source files. Keep code clear through naming and structure, and explain behavior in documentation instead.
- Do not add metadata that identifies a contributor's machine, username, email, or build path to source files, binaries, or docs.
- Keep the prompt frame: `┌───<cwd>───┤`, `├<input>`, `╰── v0.0.1 ──┤`.
- Do not add an "Access granted" banner. ( cuz it's corny )
- Do not register `sudo`, `su`, `runas`, `elevate`, or `doas`.
- Existing command names and aliases are part of the interface; rename only with a clear reason and update the docs.
- Keep tests deterministic and offline. Unit tests must not touch real network targets or require administrator rights.

## Development workflow

1. Fork the repository and create a topic branch.
2. Make your change with tests.
3. Run the test suite:

   ```powershell
   cargo test
   cargo build --release
   ```

4. If you added or changed a command, update:
   - the command table in `docs/COMMANDS.md`;
   - module counts and totals in `README.md` and `docs/index.md`;
   - any affected usage examples.
5. If your change affects release binaries and you are preparing a release, rebuild with `scripts\build-dist.ps1` and update the sizes and SHA-256 values in `README.md` and `docs/getting-started.md`.
6. Open a pull request describing what changed, why, and how you tested it.

## Adding a command

1. Add a `cmd(...)` entry in the right module under `src/commands/`.
2. Implement the handler as `fn(&mut Shell, &[String]) -> Result<(), String>`.
3. Validate arguments and return clear error messages with usage text.
4. Default to read-only behavior; require explicit flags for anything that writes or contacts a network target.
5. Add unit tests for parsing, formatting, and safety checks.
6. Update `docs/COMMANDS.md` and the counts if the registry size changes.

## Documentation style

- Use plain language and short sections.
- Keep command examples copy-pasteable.
- Do not promise a hosted website or a WinGet package. GitHub Releases is the distribution channel.
- Do not include personal contact details, local machine paths, or build machine identifiers.

## Reporting bugs

Include:

- APex version (`APex --version`) and Windows version.
- The command you ran and what you expected.
- What happened instead, including the exact error text.
- Whether you were running from a console, an elevated window, or a piped session.

Remove secrets, hostnames, and personal data from logs before posting.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
