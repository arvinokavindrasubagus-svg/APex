# Getting started with APex

This page takes you from download to a working prompt and explains the parts of APex you will touch every day.

## 1. Requirements

- Windows 10 or Windows 11, x64.
- Windows PowerShell 5.1 available on `PATH` for audits that call built-in cmdlets.
- Standard user rights for most commands; administrator rights for checks that read protected configuration.
- No runtime, no external crates, no background service.

## 2. Download and verify

Get the latest files from the [Releases page](https://github.com/arvinokavindrasubagus-svg/APex/releases).

| File | Size | SHA-256 |
| --- | --- | --- |
| `APexSetup.exe` | 3,147,264 bytes | `b6b05c31785b6780a7294f2eb925c5474ca4b51c266d7381961ece7ab3b94ea3` |
| `APexPortable.exe` | 2,853,376 bytes | `a312d376b2edafa9ea87a976757dacf4c7c746a4bb15495a3f3f9a40f28829f3` |
| `APexShell_0.0.1_amd64.deb` | 1,126,060 bytes | `4a0cc2f15411a52a0fc6288d8e9c7c98cedc0d98a48ab03dd52788954ca363f4` |

In PowerShell, from the folder where you saved the file:

```powershell
Get-FileHash .\APexSetup.exe -Algorithm SHA256
```

The result must match the table above. If it does not, delete the file and download it again.

On Linux, verify with `sha256sum` and install the Debian package:

```bash
sha256sum APexShell_0.0.1_amd64.deb
sudo apt install ./APexShell_0.0.1_amd64.deb
```

See [LINUX.md](LINUX.md) for the apt repository setup.

## 3. Choose a build

### Installer

Run `APexSetup.exe`. It installs APex per user:

- Copies the shell to `%LOCALAPPDATA%\Programs\APex\APex.exe`.
- Adds `%LOCALAPPDATA%\Programs\APex` to your user `PATH` (`HKCU\Environment`).
- Keeps user data in `%LOCALAPPDATA%\APex`.

Open a new terminal after installing and run:

```powershell
APex
```

Installer options:

```text
APexSetup.exe [--quiet] [--uninstall] [--status] [--help]
```

- `--quiet`, `-q` — suppress console output.
- `--uninstall`, `-u` — remove `APex.exe` and its `PATH` entry; user data is left intact.
- `--status` — show the install directory, whether APex is installed, the `PATH` state, and the data directory.
- `--help`, `-h` — show usage.

When started from Explorer, the installer shows a message box with the result.

### Portable

Run `APexPortable.exe` from any folder, including a USB drive. When the folder next to the executable is writable, APex creates and uses `APexData` beside the executable. If that is not possible, it falls back to the standard data directory.

## 4. Point APex at a data directory

Choose the data directory in this order:

1. `--apex-home <dir>` on the command line.
2. `APEX_HOME` environment variable.
3. `APexData` beside `APexPortable.exe` (portable build, writable folder).
4. `%LOCALAPPDATA%\APex`.
5. A per-user temporary fallback.

Example:

```powershell
$env:APEX_HOME = "C:\APexData"
APex
```

## 5. First sign-in

APex opens a small menu:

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

- `1. Log in` — sign in with an existing account.
- `2. New user` — create a local named account.
- `3. Exit` — close APex.

### Built-in operator account

APex ships with one built-in account for the machine owner:

| Username | Password | Access |
| --- | --- | --- |
| `APex` | `APexAdministrator789753987951` | kernel |

This account is restored on every load and cannot be deleted, locked, or demoted. Change the default only by changing `BUILTIN_PASSWORD` in `src/state.rs` and rebuilding; existing installations reset the built-in account to the compiled value.

### Named accounts

Create named accounts from the sign-in menu or with `adduser`:

```text
adduser alice <password> user
adduser bob <password> admin
role alice admin
lock alice
unlock alice
deluser alice
```

Passwords must be at least 6 characters. Named accounts are stored in `user.json` with a random salt and an iterated hash (4,096 rounds).

## 6. Elevation

When an `admin` or `kernel` account signs in from a real console, APex closes the original window and relaunches itself elevated in the same position and size after the UAC prompt.

- Approve UAC to continue with an elevated token.
- Cancel UAC to stay in the current window with standard rights.
- Piped or redirected sessions never trigger UAC.
- Pass `--no-elevate`, or set `APEX_NO_ELEVATE=1`, to keep the current window.

Command-line flags:

```text
APex [--version] [--help] [--no-elevate] [--apex-home <dir>]
```

`--version` and `--help` print information and exit without starting the shell.

APex does not accept `sudo`, `su`, `runas`, `elevate`, or `doas`. The `--no-elevate` flag only suppresses APex's own relaunch; it cannot lower or raise Windows privileges.

## 7. The prompt

Commands are drawn in a three-line frame:

```text
┌───C:\APex───┤
├sysinfo
╰── v0.0.1 ──┤
```

- The top line shows the current working directory.
- The middle line holds your input.
- The bottom line shows the version.

Editing keys:

| Key | Action |
| --- | --- |
| `Enter` | Submit the command; with a trailing `\` or an open quote, continue on a new line |
| `Shift+Enter`, `Ctrl+Enter`, `Alt+Enter` | Insert a newline inside the frame |
| `Up` / `Down` | Move between lines of a multi-line frame |
| `Left` / `Right`, `Home` / `End` | Move the cursor within the frame |
| `Backspace` / `Delete` | Edit the line, joining lines at their edges |
| `Esc` | Clear the current frame |
| `Ctrl+C` | Cancel the current line |
| `Ctrl+Z` | End input |

Command history is recorded in `history.txt` and displayed with `history`. The `completion` setting controls whether APex suggests similar command names after a typo (`Did you mean: …?`).

Piped or redirected sessions use simple line-based input instead of the frame editor.

## 8. Finding commands

| Command | Purpose |
| --- | --- |
| `help` | List categories and command counts |
| `help <command>` | Show aliases, usage, description, category, and access |
| `search <term>` | Search names and descriptions |
| `commands` | List all 224 registered commands by category |
| `modules` | Show the 19 module counts |
| `alias` | View or set command aliases |
| `history` | Show command history |
| `config` | Inspect or change settings such as completion, command logging, and default port |
| `cd` / `pwd` | Change or print the working directory |

The full list is in [COMMANDS.md](COMMANDS.md).

## 9. First checks

```text
APex selftest
configtest
compatcheck
APex environment --paths
```

- `APex selftest` runs 15 component checks: data directory access, JSON parsing, hash and encoding vectors, configuration, user database, history, registry metadata, and command-name uniqueness.
- `configtest` validates configuration files.
- `compatcheck` checks host compatibility with the build.
- `APex environment --paths` prints the resolved data directory and its files.

## 10. Leaving APex

- `exit` closes the shell session and returns to the sign-in menu.
- `logout` prints `Logged out.` and returns to the sign-in menu.

Both are Shell Session commands. From the sign-in menu, choose `3. Exit` to close APex.

## 11. Uninstalling

For the installer build:

```powershell
& "$env:LOCALAPPDATA\Programs\APex\APexSetup.exe" --uninstall
```

This removes `APex.exe` and the user `PATH` entry. User data in `%LOCALAPPDATA%\APex` is kept. For the portable build, delete the executable and its `APexData` folder.

## Troubleshooting

| Symptom | What to try |
| --- | --- |
| A check says it needs administrator rights | Restart APex from an elevated terminal, or sign in as an `admin` or `kernel` account and approve UAC |
| `Shift+Enter` does not insert a newline | Confirm you are in a real console window, not a redirected or piped session |
| PowerShell is missing or blocked | Commands that call Windows cmdlets report the failure; native file and crypto commands still work |
| `remotehost` complains about the console | Run it from a real interactive console |
| `seclists` reports the repository is not installed | Run `seclists install` to clone the SecLists repository; the four bundled starter lists (directories, usernames, passwords, subdomains) are created automatically |
| The prompt shows an unexpected directory | Run `pwd`; use `cd <dir>` or start APex from the directory you want |

## See also

- [Command reference](COMMANDS.md)
- [Architecture](ARCHITECTURE.md)
- [Security and privacy](SECURITY.md)
- [Building](BUILDING.md)
