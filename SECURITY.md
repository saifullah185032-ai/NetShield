# Security policy

## Intended use
NetShield is a defensive assessment tool. Use it only on networks and computers you own or have clear, written permission to assess. Scanning other people's systems can be illegal.

## Reporting a vulnerability in NetShield
Please report privately through GitHub: **Security > Report a vulnerability** on this repository. Include the version, steps to reproduce and the impact. Do not open a public issue for a security problem. You can expect an acknowledgement within a few days.

## Scope
In scope: the desktop app, the Agent, the Python engine (token handling, loopback binding, input validation), report generation (for example injection into HTML or spreadsheets) and the installer scripts.
Out of scope: findings that need a compromised, already-administrator account, and vulnerabilities in third-party tools such as Nmap or Wireshark (report those upstream).

## Design safeguards
- The engine listens on loopback only and requires a per-user random token.
- Targets are limited to private address space and a maximum size, in both C# and Python.
- Traffic analysis never stores payloads; typed passwords and recovered Wi-Fi keys are never saved, logged or exported.
