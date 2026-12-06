# Changelog

All notable changes, newest first. Versions follow `MAJOR.MINOR.PATCH`.

## 1.0.1
- New shield logo across the app, Agent, installer and report covers.

## 1.0.0
- Portable Agent package: one self-contained executable plus a double-click launcher.
- Dashboard marks findings on devices that did not answer in the latest scan.
- Devices skipped by the per-host limit are named in the console, never silently dropped.
- Authorised-use notice in the installer.

## 0.10.x
- **Installer:** one-file setup with a packaged engine, so end users need no Python or .NET.
- **Scans that cannot hang:** per-host time limit, no Nmap DNS pass, bounded retries, a 20-minute overall limit.
- **Real progress:** Nmap's own percentage, estimated time left and latest event in the activity console, with a stall hint.
- **Scans survive navigation:** running work continues when you open another screen; each screen shows a running banner.
- Every screen scrolls and every table fits its panel; Cancel buttons everywhere; a System Check screen with the fix for anything missing.
- Shared `NetShield.HostAssessment` library; slim `NetShield.Core`.

## 0.9.0
- Activity bar with elapsed and usual time on every long operation.
- Agent `compare` command; `NetShield.Agent.sln` for the Agent alone.

## 0.8.0
- NVD API key stored encrypted with DPAPI.
- Agent: program owner for each listening port, update recency, pending restart and Defender checks, `scan --cve`.

## 0.7.0
- Report logo, compact report table, review fixes (UTC traffic times, tcpwrapped and guessed-service findings).
- First release of the NetShield Agent.

## 0.6.0
- Complete Configuration (scan intensity, excluded hosts, retention, report branding).
- PDF export through WebView2.

## 0.5.0
- One score on every screen from a shared finding store.
- Finding lifecycle and a Findings screen; scan retention; export and clear for logs and events; MAC identity with randomised-MAC labelling.

## 0.4.0
- Scan Comparison, monitoring grace period, Excel export with formula-injection guard.

## 0.3.0
- CPE-precise CVE matching, KEV, EPSS and an NVD cache.

## 0.2.0
- Hardening: engine token, scope guard on every scan entry point, cancellable Nmap, input validators, honest CVE status, per-user data location.

## 0.1.0
- Network and Wi-Fi detection, Nmap discovery, Wi-Fi audit, password strength analysis, heuristic vulnerability checks, desktop shell.
