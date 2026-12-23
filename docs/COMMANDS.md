# APex command reference

APex v0.0.1 registers **224 commands** across **19 modules**. This reference is generated from the shell's `commands` output; run `help <command>` inside APex for full usage text, flags, and examples.

## How to read this table

- **Command** is the name you type at the APex prompt.
- **Description** is the short summary shown by `help` and `commands`.
- **Access** is the minimum APex access level: `user` or `admin`. Commands marked `admin` check or change protected configuration and work best from an elevated session.
- **Platform**: the registry is the same on Windows and Linux. On Linux, commands that depend on Windows PowerShell, WMI, the registry, or Win32 console APIs print `This command requires Windows.` See [LINUX.md](LINUX.md).

Useful discovery commands:

```text
help
help <command>
search <term>
commands
modules
```

## Contents

- [APex Extensions](#apex-extensions) (14)
- [Command Management](#command-management) (13)
- [Conversion](#conversion) (1)
- [Developer Tools](#developer-tools) (19)
- [Diagnostics](#diagnostics) (21)
- [External Tools](#external-tools) (1)
- [File Management](#file-management) (10)
- [File Operations](#file-operations) (10)
- [Network Diagnostics](#network-diagnostics) (10)
- [Network Testing](#network-testing) (10)
- [Ports](#ports) (1)
- [Security Auditing](#security-auditing) (9)
- [Security Hardening](#security-hardening) (34)
- [Shell Session](#shell-session) (2)
- [System Intelligence](#system-intelligence) (11)
- [Testing & Validation](#testing--validation) (10)
- [Threat Hunting](#threat-hunting) (20)
- [User Management](#user-management) (19)
- [Web Security](#web-security) (9)

## APex Extensions

14 commands.

| Command | Description | Access |
| --- | --- | --- |
| `APex` | Run an APex extension subcommand | user |
| `workspace` | Manage security testing workspaces | user |
| `profiles` | Manage testing profiles | user |
| `plugins` | Manage extensions | user |
| `permissions` | Audit privileged permissions | user |
| `session` | Manage testing sessions | user |
| `logs` | Manage APex logs | user |
| `environment` | Inspect the APex environment | user |
| `recovery` | Access recovery utilities | user |
| `selftest` | Test APex components | user |
| `integrity` | Verify APex installation integrity | user |
| `remotehost` | Consent-based view-only remote support | user |
| `Brute-Force` | Built-in login and code combination tester (authorized targets only) | user |
| `Subdomain` | Built-in DNS subdomain discovery with wordlists and combinations | user |

## Command Management

13 commands.

| Command | Description | Access |
| --- | --- | --- |
| `help` | Display command help | user |
| `search` | Search available commands | user |
| `alias` | Manage command aliases | user |
| `history` | Display command history | user |
| `clear` | Clear terminal output | user |
| `version` | Display shell version | user |
| `about` | Display shell information | user |
| `commands` | List available commands | user |
| `modules` | Display loaded modules | user |
| `completion` | Configure command completion | user |
| `config` | View or change APex settings | admin |
| `cd` | Change the working directory | user |
| `pwd` | Print the working directory | user |

## Conversion

1 command.

| Command | Description | Access |
| --- | --- | --- |
| `Convert` | Recreate a file in the same directory with a new file type | user |

## Developer Tools

19 commands.

| Command | Description | Access |
| --- | --- | --- |
| `encode` | Encode text | user |
| `decode` | Decode text | user |
| `hashcrack` | Compare a hash against wordlists | user |
| `jwtview` | Inspect a JWT header and payload | user |
| `uuid` | Generate random UUIDs | user |
| `genpass` | Generate a random password | user |
| `timestamp` | Convert Unix timestamps | user |
| `cronparse` | Explain a cron expression | user |
| `regex` | Validate or test a regular expression | user |
| `jsonfmt` | Format JSON | user |
| `hexview` | View hexadecimal data | user |
| `hexdiff` | Compare binary files | user |
| `jsoncheck` | Validate JSON | user |
| `bench` | Run benchmarks | user |
| `traceview` | Inspect diagnostic traces | user |
| `fileinspect` | Inspect file metadata | user |
| `bininspect` | Inspect binary metadata | user |
| `strview` | Extract readable strings | user |
| `logparse` | Parse log files | user |

## Diagnostics

21 commands.

| Command | Description | Access |
| --- | --- | --- |
| `devinfo` | Display driver and device information | user |
| `sysreport` | Generate a full system report | user |
| `crashdump` | List crash dump files | admin |
| `eventlog` | Read Windows event logs | admin |
| `winupdates` | List recently installed updates | user |
| `reliability` | Summarize recent system errors | admin |
| `ressnapshot` | Take a system resource snapshot | user |
| `battery` | Display battery and power status | user |
| `startup` | List startup programs | user |
| `wifiinfo` | Display wireless interface information | user |
| `diagnose` | Run general diagnostics | user |
| `eventview` | Display system events | admin |
| `crashview` | Inspect crash reports | admin |
| `errdecode` | Decode error codes | user |
| `reportgen` | Generate diagnostic reports | user |
| `tempcheck` | Inspect temporary storage | user |
| `resourceview` | Monitor system resources | user |
| `bootinfo` | Display boot information | user |
| `clockcheck` | Check system clock | user |
| `healthreport` | Generate health reports | user |
| `devreport` | Generate a local device diagnostic report | user |

## External Tools

1 command.

| Command | Description | Access |
| --- | --- | --- |
| `seclists` | Use the SecLists wordlists (bundled + repository) | user |

## File Management

10 commands.

| Command | Description | Access |
| --- | --- | --- |
| `filetree` | Display directory trees | user |
| `filehash` | Calculate file hashes | user |
| `filecompare` | Compare files | user |
| `filewatch` | Monitor file changes | user |
| `filemeta` | Display file metadata | user |
| `dirsize` | Calculate directory sizes | user |
| `findlarge` | Find large files | user |
| `findempty` | Find empty files | user |
| `dupecheck` | Identify duplicate files | user |
| `fileverify` | Verify file integrity | user |

## File Operations

10 commands.

| Command | Description | Access |
| --- | --- | --- |
| `fileinfo` | Display file or directory information | user |
| `findfile` | Search for files by name | user |
| `bigfiles` | Find the largest files under a path | user |
| `textsearch` | Search text inside files | user |
| `diffview` | Show a line-by-line file difference | user |
| `filesplit` | Split a file into parts | user |
| `filemerge` | Merge file parts | user |
| `organize` | Sort files into type folders (preview by default) | user |
| `filewipe` | Overwrite and remove a file | admin |
| `filetype` | Identify a file's type from its content | user |

## Network Diagnostics

10 commands.

| Command | Description | Access |
| --- | --- | --- |
| `netinfo` | Network interface information | user |
| `dnscheck` | Diagnose DNS configuration | user |
| `routeview` | Display routing tables | user |
| `portview` | View listening ports | user |
| `conntrack` | View network connections | user |
| `tlscheck` | Inspect TLS configuration | user |
| `netstats` | Display network statistics | user |
| `ipconfig` | Display IP configuration | user |
| `certview` | Inspect certificates | user |
| `nettrace` | Trace network diagnostics | user |

## Network Testing

10 commands.

| Command | Description | Access |
| --- | --- | --- |
| `scanports` | Scan TCP ports on an authorized host | user |
| `bannergrab` | Grab a service banner over TCP | user |
| `headercheck` | Inspect HTTP response headers | user |
| `robotsview` | Download and summarize robots.txt | user |
| `dirb` | Probe web paths from a wordlist | user |
| `dnsrecon` | Enumerate DNS records for a domain | user |
| `subdomains` | Probe common subdomains via DNS | user |
| `whoislookup` | Look up WHOIS registration data | user |
| `sslscan` | Inspect a TLS endpoint and certificate | user |
| `urlparse` | Break a URL into its components | user |

## Ports

1 command.

| Command | Description | Access |
| --- | --- | --- |
| `Ports` | Port discovery, setup, listening and Fire messaging | user |

## Security Auditing

9 commands.

| Command | Description | Access |
| --- | --- | --- |
| `hashfile` | Calculate file hashes | user |
| `sigcheck` | Verify digital signatures | user |
| `permcheck` | Audit file permissions | user |
| `logaudit` | Analyze security log | admin |
| `policycheck` | Audit system policies | user |
| `vulnreport` | Generate vulnerability report | admin |
| `authlog` | Review authentication logs | admin |
| `accesscheck` | Audit account access | user |
| `securityscore` | Calculate security score | admin |

## Security Hardening

34 commands.

| Command | Description | Access |
| --- | --- | --- |
| `firewallstatus` | Show firewall profile status | user |
| `firewallrules` | List enabled inbound firewall allow rules | user |
| `defenderstatus` | Show Microsoft Defender protection status | user |
| `defenderexclusions` | List Microsoft Defender exclusions | user |
| `bitlockerstatus` | Show BitLocker volume encryption status | user |
| `credguard` | Check Credential Guard configuration | user |
| `lsaprotect` | Check LSA protection and WDigest settings | user |
| `secureboot` | Check UEFI Secure Boot state | user |
| `tpmstatus` | Show TPM status and version | user |
| `smbconfig` | Audit SMB server protocol and signing settings | user |
| `smbshares` | List SMB shares and access permissions | user |
| `rdpconfig` | Audit Remote Desktop settings | user |
| `winrmstatus` | Audit WinRM service and listeners | user |
| `uacconfig` | Audit User Account Control settings | user |
| `runkeys` | List registry autorun entries | user |
| `scheduledtasks` | List non-Microsoft scheduled tasks | user |
| `wmipersist` | Check WMI event subscription persistence | user |
| `hostsfile` | Inspect the hosts file for custom entries | user |
| `proxyconfig` | Show WinINet and WinHTTP proxy configuration | user |
| `certstore` | List certificates in local certificate stores | user |
| `expiredcerts` | Find expired or expiring certificates | user |
| `vssstatus` | Check Volume Shadow Copy status | user |
| `eventlogconfig` | Audit event log sizes and retention | user |
| `sysmonstatus` | Check whether Sysmon is installed and running | user |
| `amsiproviders` | List registered AMSI providers | user |
| `applockerstatus` | Check AppLocker policy and service status | user |
| `wdacstatus` | Check Device Guard and WDAC policy status | user |
| `exploitprotection` | Inspect system exploit protection mitigations | user |
| `asrrules` | Show Defender attack surface reduction rules | user |
| `llmnrstatus` | Check LLMNR and mDNS responder settings | user |
| `ntlmstatus` | Audit NTLM and LM authentication settings | user |
| `pslogging` | Check PowerShell logging and transcription settings | user |
| `unquotedservices` | Find services with unquoted binary paths | user |
| `servicepaths` | Audit service binaries in user-writable paths | user |

## Shell Session

2 commands.

| Command | Description | Access |
| --- | --- | --- |
| `exit` | Close the APex shell | user |
| `logout` | Return to the main menu | user |

## System Intelligence

11 commands.

| Command | Description | Access |
| --- | --- | --- |
| `sysinfo` | Display system information | user |
| `syshealth` | Check system health | user |
| `procview` | View running processes | user |
| `memmap` | Display memory usage | user |
| `envscan` | Inspect environment variables | user |
| `drivers` | List installed drivers | admin |
| `services` | List system services | admin |
| `uptime` | Display system uptime | user |
| `diskinfo` | Display disk information | user |
| `hardware` | Display hardware details | user |
| `device` | Inventory connected devices (read-only) | user |

## Testing & Validation

10 commands.

| Command | Description | Access |
| --- | --- | --- |
| `testenv` | Validate testing environments | user |
| `sandboxcheck` | Verify sandbox isolation | user |
| `configtest` | Validate configurations | user |
| `apitest` | Test authorized API endpoints | user |
| `loadtest` | Run controlled load tests | user |
| `responsetest` | Test application responses | user |
| `inputcheck` | Validate input handling | user |
| `outputcheck` | Validate output handling | user |
| `depcheck` | Inspect dependencies | user |
| `compatcheck` | Check compatibility | user |

## Threat Hunting

20 commands.

| Command | Description | Access |
| --- | --- | --- |
| `iocscan` | Scan text files for IPs, URLs, hashes and emails | user |
| `suspiciousstrings` | Find suspicious command and script patterns | user |
| `scriptscan` | Audit a script file for risky constructs | user |
| `base64scan` | Find and decode base64 blobs in files | user |
| `urlscan` | Extract and summarize URLs from text files | user |
| `apikeyscan` | Scan files for exposed secrets and API keys | user |
| `entropycheck` | Find high-entropy (packed or encrypted) files | user |
| `doubleext` | Find double-extension and spoofed-type files | user |
| `filetypecheck` | Compare file magic bytes with extensions | user |
| `adscheck` | Find NTFS alternate data streams | user |
| `hiddenscan` | List hidden and system files and folders | user |
| `recentfiles` | List recently modified files | user |
| `executablescan` | Inventory executable and script files with hashes | user |
| `startupfolders` | List Startup folder contents | user |
| `tempfiles` | List recent executables and scripts in temp folders | user |
| `prefetchview` | List Windows Prefetch execution artifacts | user |
| `recentdocs` | List recent document shortcuts | user |
| `jumplistview` | List Jump List automatic and custom destinations | user |
| `evtxfiles` | List Windows event log files by size | user |
| `amcacheview` | Inspect Amcache and RecentFileCache artifacts | user |

## User Management

19 commands.

| Command | Description | Access |
| --- | --- | --- |
| `userinfo` | Display user information | user |
| `whoami` | Display the current user and session | user |
| `passwd` | Change your password (or reset another user's as admin) | user |
| `userlist` | List local APex users | user |
| `adduser` | Create a new local user | admin |
| `deluser` | Delete a local user | admin |
| `role` | Change a user's role | admin |
| `lock` | Lock a user account | admin |
| `unlock` | Unlock a user account | admin |
| `accesslog` | Display recent authentication attempts | admin |
| `userview` | Display user accounts | user |
| `roleview` | Display user roles | user |
| `groupview` | Display user groups | user |
| `sessionview` | View active sessions | user |
| `authcheck` | Inspect authentication settings | user |
| `passwordpolicy` | Inspect password policies | user |
| `privcheck` | Audit privilege assignments | admin |
| `accountaudit` | Audit user accounts | admin |
| `permissionmap` | Map permission assignments | user |

## Web Security

9 commands.

| Command | Description | Access |
| --- | --- | --- |
| `secheaders` | Audit HTTP security response headers | user |
| `cspaudit` | Review Content-Security-Policy directives | user |
| `cookieaudit` | Audit cookie security attributes | user |
| `corscheck` | Test CORS policy for permissive settings | user |
| `httpmethods` | Check allowed HTTP methods and TRACE support | user |
| `robotsaudit` | Review robots.txt for sensitive path disclosures | user |
| `jsaudit` | Review page scripts for secrets and risky sinks | user |
| `mixedcontent` | Find insecure HTTP resources referenced by an HTTPS page | user |
| `authscan` | Scan one authorized host for exposed paths | user |

## Notes

- Command names are case-insensitive. Several commands have aliases; `help <command>` lists them.
- `APex <subcommand>` routes to 13 extension subcommands: `workspace`, `profiles`, `plugins`, `permissions`, `session`, `logs`, `environment`, `recovery`, `selftest`, `integrity`, `remotehost`, `Brute-Force`, and `Subdomain`.
- The names `sudo`, `su`, `runas`, `elevate`, and `doas` are deliberately not registered.
- Access levels are local APex tiers. The Windows token APex runs under still limits every command.
- `device --crack`, `device --control`, and `device --pair` are refused; `device` is a read-only inventory.
- Payload creation and internet-wide scanning are not implemented. See [SECURITY.md](../SECURITY.md).
