# Security and privacy

This page explains the authorized-use boundary, the safety properties APex is designed to keep, and how APex handles data on your machine.

## Unauthorized use is not the project's fault — it is yours

APex does not grant access, consent, or legal authority. If you use it against a system, account, network, or person without explicit permission, that decision and its consequences are entirely your responsibility. The APex project does not authorize, endorse, or accept liability for unauthorized use.

Rules to read first:

1. **Get written authorization first.** Know the target, the scope, the time window, and who can stop the test. "A friend asked me" is not a scope document.
2. **Stay inside the scope.** One out-of-scope IP, account, or device can turn an assessment into an incident. If you are unsure, stop and ask the owner.
3. **No malware, no surveillance, no disruption.** APex is for diagnostics and authorized assessment. It is not for deploying payloads, stealing cookies, locking files, or watching people.
4. **Handle findings like evidence.** Output can contain hostnames, usernames, paths, and indicators. Store it securely, share only with the engagement owner, and delete it when the work is done.
5. **Follow the law where you are.** Computer-misuse, privacy, and export rules differ by country. Authorization from a client does not override the law.

## What APex deliberately does not do

The following capabilities are out of scope and are not implemented in this repository:

- Creating payloads or malware, including reverse shells, spyware, ransomware, cookie stealers, and USB malware.
- Cracking, controlling, or pairing devices through the `device` command. `device --crack`, `device --control`, and `device --pair` are refused.
- Scanning the public internet for vulnerable devices, cameras, RDP services, or other exposed hosts.
- Privilege escalation through the shell. The names `sudo`, `su`, `runas`, `elevate`, and `doas` are not registered and are refused if typed.
- Hidden command channels in `remotehost`. The viewer can send only `BYE`.

If you need one of these behaviors, this is not the right tool. Do not add them to forks and present them as APex.

## Safety properties of sensitive commands

### `device` and `devreport`

`device` is a read-only inventory of present devices using Windows device and printer data. It does not pair, reset, configure, write to, or control devices. Printer output adds an inferred connection column (`Wired`, `Network`, or `Virtual`) and ends with a reminder that no devices were modified.

`devreport` builds a local, read-only diagnostic report from device inventory, problem devices, printer queues, storage health, battery state, and optionally Kernel-PnP events. It can print to the console, save to the reports folder, write JSON, or write to a chosen file.

### `authscan`

`authscan <origin-url> --authorized <host>` is a bounded, single-origin HTTP path check for a host you are authorized to test.

- The authorization host must exactly match the origin host.
- Only the origin is scanned; redirects are not followed.
- Requests are plain `GET` requests.
- A small default path set is used unless `--paths <file>` is supplied.
- Private and loopback addresses are refused by default.
- `--max`, `--delay`, and `--all-status` bound and filter the run.
- Results can be printed, saved with `--out`, or written as JSON.

It is not a general-purpose vulnerability scanner, credential tester, or crawler.

### `remotehost`

`remotehost` is intended for someone who has explicitly asked for help and is sitting at the other machine.

- The host must start `remotehost --host` and read the six-digit code to the viewer out of band.
- The host must type `ALLOW` locally before any screen data is sent.
- The viewer can send only `BYE`; there is no keyboard, mouse, clipboard, file transfer, or command channel.
- Five bad attempts close the listener, and the code becomes invalid when the session ends.
- Either side can end the session with `ESC`.
- An interactive console is required on the host side.

The transport is plain TCP and is **not encrypted**. Run it only on a trusted network or over a VPN, and clear sensitive output before approving. Anyone who can observe the network and obtain the code could read the screen stream.

### `Brute-Force` and `Subdomain`

These are built-in tools for authorized targets only. Each prints its own scope statement, and both support `--dry-run`, which shows the plan and candidate attempts without sending requests or DNS queries. `Brute-Force` also supports `--delay <ms>` between attempts. Use them only against systems you own or have explicit written permission to test, with a scope that names the target, credentials, time window, and stop condition. Run `help Brute-Force` or `help Subdomain` for the full option list, or see the built-in usage text printed by each command.

## Local data and privacy

APex has no telemetry, no analytics, no update check, and no background service. It sends network traffic only when you run a command that performs network work.

### What is stored

| Location | Contents |
| --- | --- |
| `user.json` | Local accounts: username, random salt, iterated password hash, iteration count, role, creation time, built-in flag |
| `config.json` | Completion, command-logging, default port, seclists directory, aliases, last workspace |
| `locks.json` | Locked usernames |
| `history.txt` | Commands you entered |
| `sessions.json` | Session records |
| `logs/access.log` | Username, result, and detail for sign-in attempts |
| `logs/APex.log` | Activity, including executed commands when `log_commands` is on |
| `logs/trace.log` | Error details for failed or refused commands |
| `workspaces/`, `profiles/`, `plugins/`, `recovery/`, `integrity/`, `reports/`, `ports/`, `tmp/`, `seclists/`, `handoff/` | Data for extensions and tools, generated reports, and short-lived elevation tokens |

### What to know

- **Command history and logs may contain sensitive values** you type, including paths, hostnames, usernames, or arguments. Avoid typing secrets into commands; clear or redact notepad outputs before sharing.
- **Reports and scan results can contain host and network details.** Treat them as confidential engagement data.
- **Password hashes are local account checks**, using a random salt and 4,096 iterations. They are not a hardened password vault, and the built-in default password is public in the source. If you rely on APex account separation, change the built-in password in `src/state.rs` and rebuild, and create named accounts for daily use.
- **APex access levels are not Windows security.** A `user`-level APex session running as a Windows administrator still has administrator rights in the operating system. Run APex from the least-privileged Windows account that can do the job.
- **Elevation requires UAC consent.** APex never bypasses UAC and never prompts from piped or redirected sessions.
- **The elevation handoff token** is a random 64-character nonce, expires after 120 seconds, and is deleted when claimed.
- **Uninstall leaves user data intact.** Delete the data directory yourself if you want reports, logs, and accounts removed.

### Hardening recommendations

- Keep the data directory on a location only your Windows account can read.
- Set `APEX_HOME` (or use the portable build's `APexData`) for engagements so evidence stays in one controlled folder.
- Review `config.json` and set command logging according to your engagement rules.
- Verify release hashes before running a build.
- Clear sensitive console output before starting a remote support session.

## Reporting a security problem

Do not open a public issue for vulnerabilities. Follow the process in the repository's [SECURITY.md](../SECURITY.md).
