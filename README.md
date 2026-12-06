<p align="center">
  <img src="docs/images/banner.svg" alt="NetShield: defensive network security assessment for Windows" width="100%">
</p>

<p align="center">
  <a href="https://github.com/saifullah185032-ai/NetShield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/saifullah185032-ai/NetShield/actions/workflows/ci.yml/badge.svg"></a>
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white">
  <img alt="Windows" src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4?logo=windows&logoColor=white">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/engine-Python%203.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-270%2B-3ddc97">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.1-3ddc97">
</p>

**NetShield** is a Windows desktop application for assessing the security of a network **you own or are authorised to test**. It discovers what is connected, checks Wi-Fi encryption, finds risky services, matches software versions to known CVEs, scores the result with a formula it shows you, and tracks whether your fixes worked.

It is built as a defensive tool: it refuses public address space, never reads traffic payloads, and says "unknown" or "lead to verify" rather than inventing certainty.

## Highlights

| | |
|---|---|
| **Network discovery** | Nmap-based host, port and service discovery with live progress, per-host time limits and a hard private-address allowlist |
| **Vulnerability analysis** | Heuristic port/protocol rules plus **exact-CPE** matching against the NVD, flagged **KEV** (known exploited) and ranked by **EPSS** |
| **One explainable score** | 0-100 and a letter grade; the formula is shown on screen and in every report |
| **Finding lifecycle** | Open, acknowledged, accepted risk, fixed, false positive, each with a written reason; only active findings are scored |
| **Scan comparison** | Compare two scans (new and closed ports, new and resolved findings, score before and after) to prove a fix worked |
| **This PC Security + Agent** | The same host-assessment engine as a screen in the app **and** as a portable single-file command-line Agent |
| **Wi-Fi security audit** | Flags open, WEP and TKIP networks from the Windows WLAN API |
| **Password Security Lab** | Strength analysis, offline hash audit and recovery of Wi-Fi keys saved on this PC; no plaintext is saved, logged or exported |
| **Traffic analysis** | TShark capture window with protocol breakdown, top talkers, DNS lookups and unencrypted-protocol detection (metadata only) |
| **Reports** | HTML, PDF (through WebView2) and Excel with a formula-injection guard |
| **Device monitoring** | Background scans, new-device alerts, MAC identity handling for randomised addresses |
| **Local-first** | Data stays in a local SQLite file; the only outbound calls are to NVD and FIRST for CVE and EPSS data |

## Screenshots

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="NetShield dashboard: risk score 89 (B), device count, findings by severity and the fix-first list" width="100%">
  <br><em>Dashboard: one score, findings by severity and a "fix first" list. The activity console at the bottom shows real Nmap progress.</em>
</p>

<p align="center">
  <img src="docs/screenshots/network-discovery.png" alt="NetShield network discovery: live adapter list, visible Wi-Fi networks and a running Nmap scan with progress and log" width="100%">
  <br><em>Network Discovery: a running scan with Nmap's own progress. Wi-Fi names and MAC addresses are redacted in this image.</em>
</p>

## Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="NetShield architecture: WPF desktop and CLI agent over shared .NET libraries, a loopback-only Python engine for Nmap and TShark, and local SQLite storage" width="100%">
</p>

The desktop app talks to a small Python engine over loopback HTTP. The engine only accepts typed jobs (no raw command strings) and is protected by a per-user secret token and a Host-header check. Full detail, sequence diagram and scoring rules are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```mermaid
flowchart LR
    A[Desktop app] -->|typed job + token| B[Python engine<br/>127.0.0.1 only]
    B --> C[Nmap]
    B --> D[TShark]
    A --> E[(SQLite)]
    A -->|CPE lookup| F[NVD API]
    A -->|exploit probability| G[FIRST EPSS]
    E --> H[Findings and risk score]
    H --> I[HTML / PDF / Excel report]
```

## Quick start

**Requirements:** Windows 10/11, the .NET 10 SDK and Visual Studio 2022+ (".NET desktop development" workload).

```powershell
git clone https://github.com/saifullah185032-ai/NetShield.git
cd NetShield
```

1. Open `NetShield.sln`, set **NetShield.Desktop** as the startup project and press **F5**. The app creates its local database on first run.
2. For network scans install **[Nmap](https://nmap.org/download.html)** yourself (it is not bundled; see [third-party notices](THIRD_PARTY_NOTICES.md)) and confirm with `nmap -V` in a new terminal.
3. The app starts its Python engine automatically. To run it by hand:

```powershell
cd python-engine
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8765
```

4. For **Traffic Analysis** also install Wireshark (TShark and Npcap) and run NetShield as Administrator.

Optional: set `NETSHIELD_NVD_API_KEY` (or save a key in **Configuration**, stored with Windows DPAPI) to raise the NVD rate limit.

### The portable Agent

```powershell
dotnet run --project src/NetShield.Agent -- scan --cve --output-dir .\report
dotnet run --project src/NetShield.Agent -- compare before.json after.json
```

It assesses only the computer it runs on, writes `result.json` and `report.html`, and returns exit code `1` when findings reach a threshold you choose, so it fits scheduled tasks and CI. See [`documentation/AGENT_QUICKSTART.md`](documentation/AGENT_QUICKSTART.md).

## Tests

```powershell
dotnet test                                   # 220+ C# tests (xUnit + FluentAssertions)
cd python-engine; pip install -r requirements-dev.txt; pytest   # 46 engine tests, no Nmap needed
```

The engine tests use a fake `nmap`, so they run anywhere. CI runs both suites on every push.

## Safety model

- **Private space only.** Public addresses, ranges larger than /16 and anything outside your configured authorised ranges are refused, in C# and again in the engine.
- **No payloads.** Traffic analysis records addresses, protocol names, sizes and DNS lookups, never content.
- **Honest confidence.** Every finding carries its evidence and confidence; keyword-only CVE matches are listed but not scored.
- **Local engine.** Loopback only, random per-user token, Host-header check against DNS rebinding.
- **Secrets stay secret.** Typed passwords and recovered Wi-Fi keys are never saved, logged or exported.

Use NetShield only on networks and computers you own or have written permission to assess. See [`SECURITY.md`](SECURITY.md).

## Repository layout

```
src/            .NET projects (Desktop, Agent, API, Domain, Core, Application, Infrastructure,
                ScanOrchestration, RiskAssessment, Vulnerability, Scanner, WifiAudit,
                PasswordLab, HostAssessment)
python-engine/  FastAPI engine that runs Nmap and TShark
tests/          xUnit test projects
installer/      Inno Setup script and one-click build scripts
documentation/  User guide and Agent design
docs/           Architecture and diagrams
assets/         Logo files
```

## Documentation

- [User guide](documentation/USER_GUIDE.md): every screen in plain language
- [Architecture](docs/ARCHITECTURE.md): components, data flow, scoring, CVE matching
- [Agent quick start](documentation/AGENT_QUICKSTART.md) and [design](documentation/DESIGN_NetShield_Agent.md)
- [Changelog](CHANGELOG.md) and [roadmap](ROADMAP.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## Status

Version 1.0.1. The core scan, comparison, reporting and Agent workflows are complete; items still open are listed in the [roadmap](ROADMAP.md). CVE data comes from the NVD API; NetShield is not endorsed or certified by the NVD. EPSS data is provided by [FIRST](https://www.first.org/epss).

## Author

Built by **Saif Ullah**, Enterprise Solutions Consultant. [Portfolio](https://saifullah185032-ai.github.io/) · [LinkedIn](https://www.linkedin.com/in/saif-ullah-1754b086/)

## Usage terms

No open-source licence is attached to this repository, so all rights are reserved: you are welcome to read the code and run it for your own assessments, but please ask before redistributing or reusing it.
