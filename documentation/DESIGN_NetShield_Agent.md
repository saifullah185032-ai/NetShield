# Design: NetShield Agent (standalone scan utility)

Status: **v0.2 (release 0.8.0)**: `scan`, `inventory`, `selftest`, `version`; software inventory, listening ports with bind scope and owning program, 12 configuration checks, `--cve` matching of ~26 recognised products by exact CPE, JSON and HTML report, exit codes. Not yet: individual missing patches, accounts/password policy/BitLocker, UDP owners, traffic monitoring, Excel/PDF, and the `NetShield.Core` extraction (step A0). The rest of this document is the plan.

## 1. Purpose
A small command-line program that runs on **any Windows machine, with no UI and no database**, scans *that machine* for
vulnerabilities and weak configuration, optionally watches its network traffic for a period, and writes a report.
It is for the cases where installing the full desktop app is not wanted: an IT administrator checking a laptop, a
scheduled weekly run, a before/after check around a fix, a quick look during an incident.

Non-goals: no exploitation, no remote administration, no persistent service, no central server (v1), no scanning other
machines in v1 (that stays in the desktop app and engine, because it needs Nmap and its licence terms).

## 2. Principles
- **Read-only and local-first.** It changes nothing on the machine. Anything needing elevation is marked
  "skipped (needs Administrator)" instead of failing, and the report says what could not be checked.
- **Same safety rules as the app:** metadata only for traffic, no payloads, no password material, no exploitation.
- **Honest output.** Every finding carries its evidence and a confidence level (same tiers as the app: exact CPE,
  keyword+version, keyword, heuristic, configuration fact). A lookup that failed is reported as failed, never as clean.
- **Deterministic automation.** Stable exit codes, machine-readable JSON, no prompts when `--quiet`.
- **Works offline** from a cached CVE snapshot (`--offline`), with a clear note that results may be stale.
- **One codebase with the app:** the Agent and Desktop both use `NetShield.Core`.

## 3. Command line
```
netshield-agent <command> [options]

  scan        Host vulnerability and configuration assessment (default)
  monitor     Observe this machine's network traffic for a period
  report      Render reports from a saved result.json (no scanning)
  compare     Compare two result.json files (before/after)
  inventory   Installed software and listening ports only (fast, no CVE lookups)
  selftest    Check prerequisites (admin, tshark/ETW, network to NVD) and print what would be skipped
  version
```
| Option | Meaning |
|---|---|
| `--output-dir <path>` | Where result.json and reports are written (default `.\netshield-<host>-<timestamp>`) |
| `--format json,html,xlsx,csv` | Report formats (default `json,html`) |
| `--duration <s>` (monitor) | Capture window; `--interval <s>` writes a rolling summary line (JSONL) for long runs |
| `--offline` | Use the local CVE cache only; never contact NVD/FIRST |
| `--severity-threshold <low\|medium\|high\|critical>` | Lowest severity that makes the exit code non-zero |
| `--redact` | Replace host/user names with stable hashes so a report can be shared |
| `--quiet` / `--verbose` | Output control |

**Exit codes:** `0` completed, nothing at or above the threshold · `1` completed, findings at/above the threshold ·
`2` usage error · `3` prerequisite missing (for example monitor needs Administrator) · `4` completed but incomplete
(CVE lookups failed or were skipped; the report lists which) · `10+` unexpected error.

## 4. What `scan` checks
| Category | Check | How (Windows API, read-only) | Needs admin |
|---|---|---|---|
| Platform | OS edition/build, support status, last install date of updates, pending reboot | Registry, WMI `Win32_QuickFixEngineering`, Component-Based Servicing keys | No |
| Missing patches (later) | Updates not installed | Windows Update Agent search (online) or Microsoft's offline scan cab | No / Yes |
| Software inventory | Name, version, publisher of installed programs | Registry Uninstall keys (HKLM 32/64, HKCU), AppX list | No |
| CVE matching | Software to CVEs | Curated alias table + NVD CPE dictionary search to find the CPE, then the same `CveLookupService` (exact CPE > keyword+version > keyword), KEV, EPSS | No |
| Listening ports | Port, protocol, **bind address (loopback vs all interfaces)**, owning process and service | `GetExtendedTcpTable` / `GetExtendedUdpTable` | No (owner of other users' processes: Yes) |
| Exposure rules | Risky services exposed beyond loopback (Telnet, FTP, SMB, RDP, WinRM, databases) | Port inventory + the existing heuristic rules, but with real bind information (fewer false alarms than a network scan) | No |
| Services | Unquoted service paths; services running as SYSTEM from user-writable folders | Service Control Manager + ACL read | No |
| Network config | Firewall profiles on/off, SMBv1 enabled, SMB signing, RDP and NLA, WinRM, LLMNR/NetBIOS | Registry, `MSFT_NetFirewallProfile`, optional-feature state | Some |
| Accounts | Local administrators, Guest enabled, password policy, auto-logon configured (presence only; the value is never read) | `NetLocalGroupGetMembers`, `NetUserModalsGet`, registry | No |
| Endpoint protection | Defender state and signature age, BitLocker, Secure Boot, TPM | `MSFT_MpComputerStatus`, `Win32_EncryptableVolume`, firmware APIs | BitLocker: Yes |

Never read: passwords, tokens, browser data, document contents, registry values that hold secrets.

## 5. What `monitor` does
Goal: who is this machine talking to, and is anything unencrypted or unusual. **Metadata only.**

Two collection options (decision for the person: start with B):
- **A. TShark** (same as the desktop app). Needs Wireshark and Npcap installed (not bundled: their licences restrict redistribution, see `THIRD_PARTY_NOTICES.md`). Gives
  protocol dissection and DNS names.
- **B. ETW (Event Tracing for Windows)** via the Microsoft TraceEvent library (verify package and version in the NuGet UI): no driver,
  no Npcap; kernel network events give **per-process** connections (remote address/port, bytes), the DNS-Client provider gives queried
  names. Needs Administrator. This is the recommended default because it also answers "*which program* made this connection".

Output per window: top talkers **by process**, remote ports and protocols by port, DNS names queried, connections on
unencrypted ports (21, 23, 80, 110, 143...), first-seen remote hosts, and a labelled **heuristic** for regular-interval
connections (possible beaconing). Everything is flagged as observation, not verdict. Long runs write rolling JSONL so memory stays bounded.

Privacy: DNS names reveal browsing; the report supports `--redact` and the person is told this before the first run.

## 6. Architecture
```
NetShield.Core          (new class library, no UI, no database)
  ScopeGuard, Ipv4Range, CveLookupService (+ NvdCache, CpeName), VulnerabilityAnalyzer, RiskScoringService,
  ScanComparer, SpreadsheetSafe, UtcTime, AssessmentResult model + JSON schema, report builders (HTML, XLSX, CSV)
NetShield.Agent.Windows (Windows-only collectors: inventory, ports, posture checks, ETW)
NetShield.Agent         (console app: argument parsing, orchestration, exit codes)
NetShield.Desktop       (existing WPF app, now also references Core)
```
The Agent needs **no Python and no Nmap** (host mode is pure .NET). Single-file, self-contained, win-x64 publish; code-signed.

### Result file (`result.json`, versioned)
`schemaVersion`, `tool{name,version}`, `host{name|hash,os,build,architecture,elevated}`, `startedUtc/finishedUtc`, `inventory[]`,
`listeningPorts[]`, `postureChecks[{id,status:pass|fail|skipped|error,evidence,severity,remediation}]`, `findings[{...,confidence,source}]`,
`cves[{id,cvss,epss,knownExploited,basis,component}]`, `traffic{...}`, `risk{score,grade,explanation}`,
`coverage{checksRun,checksSkipped,lookupsFailed,notes}`. `report` and `compare` work from this file alone.

## 7. Report
Self-contained HTML (no external resources): executive summary (score, top 5 actions), findings by severity with evidence and
remediation, software and CVE table (basis/KEV/EPSS), listening ports, posture checks, traffic summary, **"What could not be
checked and why"**, scope/disclaimer, NVD attribution. XLSX (Summary, Findings, Software, Ports, Posture, Traffic) and CSV through
`SpreadsheetSafe`. PDF later (same decision as the app).

## 8. Security and privacy
Runs unelevated by default. Only software names/versions/CPEs go to NVD/FIRST (document this; `--offline` avoids it).
No inbound listener. Signed binary. Tampering with the report file is out of scope; if integrity matters, add a SHA-256 manifest.

## 9. Deployment
Copy-and-run; optional MSI later. Scheduled weekly example: `schtasks /create /tn NetShieldWeekly /sc weekly /tr "netshield-agent scan --quiet --output-dir D:\reports --severity-threshold high" /ru SYSTEM`.
RMM tools read the exit code and `result.json`.

## 10. Build plan
| Step | Content | Done when |
|---|---|---|
| A0 | Extract `NetShield.Core` from RiskAssessment/Vulnerability/Application; Desktop uses it | Desktop builds and all tests pass unchanged |
| A1 | Result model + schema; `inventory` (software, ports with owners) | JSON validates; ports match `netstat` |
| A2 | CPE mapping for software, CVE lookup via Core | Known test machine produces the expected CVEs |
| A3 | Posture checks (table in section 4) | Each check has pass/fail/skipped tests with faked providers |
| A4 | `report`, `compare` (HTML/XLSX/CSV) | Reports open cleanly; formula-injection test passes |
| A5 | `monitor` (ETW first) | 60 s capture on a test machine matches Resource Monitor |
| A6 | Packaging, signing, docs | Clean-machine run from a USB stick |

## 11. Open questions
Windows only at first? Need a central place to collect results? Report language(s)
(English only, or Arabic too)? PDF required? Is TraceEvent (ETW) acceptable instead of TShark for traffic?
