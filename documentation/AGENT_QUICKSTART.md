# NetShield Agent: quick start

A command-line tool that assesses **the machine it runs on**: no window, no database, nothing installed. It is read-only: it changes nothing.

## The portable Agent package (for other computers)
Build it with **`installer\Build-Agent-Package.bat`** (needs only the .NET 10 SDK). It writes `installer\Output\NetShield-Agent-<version>.zip` containing:
- `netshield-agent.exe`: **one self-contained file**, no .NET or Python needed on the target PC;
- `Scan-This-PC.bat`: double-click; it asks for Administrator rights, scans, and opens the report from the `Results` folder next to it;
- `README.txt`: short instructions.
The full installer (`NetShield-Setup-<version>.exe`) also installs the Agent (`Program Files\NetShield\agent`) with a Start-menu entry "Agent: scan this PC".

## Open it in Visual Studio
Open **`NetShield.Agent.sln`** (in the repository folder, next to `NetShield.sln`): File > Open > Project/Solution. It shows `NetShield.Agent`, `NetShield.Agent.Tests`
and the projects they use. The Agent program is in this solution only; the assessment code it shares with the app is the `NetShield.HostAssessment` project.

## Build and run from a terminal
```
dotnet build NetShield.Agent.sln
dotnet test  tests/NetShield.Agent.Tests
dotnet run --project src/NetShield.Agent -- selftest
dotnet run --project src/NetShield.Agent -- scan --output-dir C:\temp\agent-report
```
The built program is `src\NetShield.Agent\bin\Debug\net10.0-windows\netshield-agent.exe`; for other PCs use the portable package above (self-contained: no runtime needed).

## Commands
| Command | What it does |
|---|---|
| `scan` (default) | software + listening ports + 9 configuration checks; writes `result.json` and `report.html` |
| `inventory` | software and listening ports only |
| `compare <before.json> <after.json>` | what is new / fixed between two results (any computer; `--severity-threshold` sets exit code 1 if something new at or above it appeared) |
| `selftest` | shows who it runs as, what it can read, and what this version does not check |
| `version` | prints the version |

Options: `--output-dir <folder>`, `--format json,html`, `--cve` (look up CVEs for recognised installed programs in NVD; needs internet; an NVD API key saved in the desktop app is *not* shared with the Agent, set `NETSHIELD_NVD_API_KEY` for it), `--severity-threshold low|medium|high|critical` (exit code 1 if a finding is at or above it), `--quiet`.
Exit codes: `0` done, nothing at/above the threshold; `1` findings at/above the threshold; `2` usage error; `3` not Windows; `10` unexpected error.

## What the console shows (0.10.1)
A header (host, account), one timestamped line per real step, then a result block: score and grade, the findings by severity, **every finding with its evidence**, the first fix to make, how many items
were not covered, and where `result.json` / `report.html` were written. A finding always says what is wrong ("Windows Firewall is OFF for the public network profile"), never the healthy-state wording.

## What it checks
Windows Firewall (domain, private, public), time since the last successful update installation, a pending restart, Microsoft Defender real-time protection, SMBv1, Remote Desktop and Network Level Authentication, UAC, LLMNR, automatic sign-in (whether it is on; the
stored password is never read), a policy that disables Microsoft Defender, and every TCP port listening on a non-loopback address, with the program that owns it (assessed with the same rules
as the desktop app). A setting it cannot read is reported as **Unknown**, never as a pass.

## What it does not do yet
Individual missing Windows patches, accounts/password policy/BitLocker, UDP owners, traffic monitoring. CVE matching (`--cve`) covers only the ~26 products on the built-in recognition list; the report says how many installed programs that was. Every report lists these under
"What was not checked", so a clean result is never mistaken for full coverage.

## Scheduling example
`schtasks /create /tn NetShieldWeekly /sc weekly /tr "C:\tools\netshield-agent.exe scan --quiet --output-dir D:\reports --severity-threshold high" /ru SYSTEM`
