# Architecture

NetShield is a layered .NET solution with a small Python process for the tools that need raw network access.

![Architecture](images/architecture.svg)

## Projects

| Project | Responsibility |
|---|---|
| `NetShield.Desktop` | WPF shell (MVVM), screens, activity console, dark theme |
| `NetShield.Agent` | Command-line host assessment; one self-contained executable |
| `NetShield.HostAssessment` | Registry, listening ports with owning program, posture checks; shared by the Desktop and the Agent |
| `NetShield.Core` | Risk score and finding-status rules (depends only on the domain types) |
| `NetShield.Domain` / `Application` | Entities, DTOs and contracts |
| `NetShield.Infrastructure` | EF Core with SQLite, schema upgrade, retention |
| `NetShield.ScanOrchestration` | Submits jobs to the engine, tracks progress, persists devices and ports |
| `NetShield.RiskAssessment` | Scope guard, finding store, scan comparison, monitoring, report and Excel builders |
| `NetShield.Vulnerability` | Heuristic rules, CPE building, NVD lookup with cache, KEV and EPSS enrichment |
| `NetShield.Scanner` / `WifiAudit` / `PasswordLab` | Adapter and Wi-Fi detection, encryption analysis, password and hash analysis |
| `python-engine` | FastAPI service wrapping Nmap and TShark behind typed jobs |

## A discovery scan

```mermaid
sequenceDiagram
    actor U as User
    participant D as Desktop
    participant S as ScopeGuard
    participant E as Python engine
    participant N as Nmap
    participant DB as SQLite
    U->>D: Run Discovery Scan (192.168.1.0/24)
    D->>S: Is this target allowed?
    S-->>D: private range, within authorised ranges
    D->>E: POST /jobs {type: Discovery, target, intensity}
    E->>E: validate again (private only, size cap, exclusions)
    E->>N: nmap with host timeout, retries, no DNS pass
    N-->>E: progress lines, then XML
    D->>E: poll job status
    E-->>D: real percentage, ETA, latest event
    E-->>D: devices, ports, services
    D->>DB: persist devices, ports, scan
```

Progress shown in the app is only what Nmap actually printed. A device that exceeds the per-host time limit is skipped and the console says which one.

## From open port to score

```mermaid
flowchart TD
    A[Open ports and services] --> B[Heuristic rules<br/>Telnet, RDP, Redis, MongoDB, VNC, SMB]
    A --> C[Service version to CPE]
    C --> D{Exact CPE match in NVD?}
    D -->|yes| E[CVE with CVSS, KEV flag, EPSS]
    D -->|keyword only| F[Lead to verify<br/>listed, not scored]
    B --> G[Findings]
    E --> G
    G --> H{Status active?}
    H -->|open or acknowledged| I[Scored]
    H -->|fixed, accepted, false positive| J[Listed, not scored]
    I --> K[Score and grade]
```

### Scoring

The score starts at 100 and deducts points per active finding.

| Severity | Deduction |
|---|---|
| Critical | 25 |
| High | 12 |
| Medium | 5 |
| Low | 1 |

Floor 0. Grades: A at 90 and above, B at 75, C at 60, D at 40, F below. The explanation text with the actual counts is part of every report. A known-exploited (KEV) CVE is raised to at least High.

## Local engine security

- Binds to `127.0.0.1` only; a Host-header check blocks DNS rebinding.
- A random 256-bit token is created per user (`%LocalAppData%\NetShield\engine.token`) and required on every request.
- No endpoint accepts a command string. Each job type maps to one reviewed function and its parameters are validated first.
- Targets must be private or link-local and no larger than a /16; excluded hosts and authorised ranges from Configuration are enforced in both languages.

## Data and privacy

- Database, logs and caches live in `%LocalAppData%\NetShield`.
- NVD answers are cached for 24 hours (successful answers only).
- Only product names, versions and CPE strings are sent to NVD and FIRST; an NVD API key is stored with Windows DPAPI.
- Reports and exports neutralise spreadsheet formulas in any text that could start with `=`, `+`, `-` or `@`.

## Design decisions

| Decision | Reason |
|---|---|
| Python engine instead of in-process scanning | Nmap and TShark are separate programs; a process boundary keeps privileges and failures contained |
| PDF through WebView2, not a PDF library | No extra dependency or licence terms; the report's print CSS controls page breaks |
| Nmap XML parsed with the standard library | Dropped GPL Python packages that were not needed |
| Keyword-only CVE matches are not scored | A bare protocol name once matched a 2002 CVE and cost a modern PC 10 points; leads are shown, not counted |
| Unknown is a valid result | The Agent reports "Unknown" and "not checked" instead of guessing a pass |
