# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.0.1 | Yes |

## Reporting a vulnerability

Do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting on this repository:

1. Open the repository's **Security** tab.
2. Select **Report a vulnerability**.
3. Describe the issue with enough detail to reproduce it.

If private reporting is not available, contact the repository owner through GitHub and ask for a private channel before sharing details.

## What to include

- A description of the vulnerability and its impact.
- APex version (`APex --version`) and Windows version.
- Steps to reproduce, or a minimal proof of concept.
- Whether the issue requires administrator rights, a specific configuration, or user interaction.
- Any suggested fix or mitigation.

Remove credentials, personal data, and unrelated sensitive logs.

## Scope

In scope:

- Vulnerabilities in the APex shell, installer, or bundled tools in this repository.
- Authorization or consent bypasses in `authscan`, `remotehost`, `device`, or `Brute-Force`/`Subdomain` safeguards.
- Elevation handoff weaknesses, local privilege issues within APex's own boundaries, or unsafe defaults.
- Anything that causes APex to exceed its documented behavior.

Out of scope:

- Reports that require features APex intentionally does not implement, such as payload creation, device cracking, or internet-wide scanning.
- Issues in third-party tools or Windows itself that APex merely invokes.
- Missing hardening features in a local diagnostic shell that is not a security boundary for Windows.
- Social engineering, phishing, or physical access attacks.

## Handling

Reports are reviewed on a best-effort basis. Valid reports are fixed and credited in release notes unless you prefer otherwise. Please allow time for a fix before public disclosure.

## Safe harbor

Good-faith security research that follows this policy, avoids privacy violations and service disruption, and gives reasonable time to fix the issue will not be pursued by the project.
