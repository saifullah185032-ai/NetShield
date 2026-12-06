# Third-party notices

NetShield uses the components below. Licenses are recorded to the best of the
maintainers' knowledge as of **16 November 2026**. **Verify each one against the
package's own license file (and re-check after any version change) before you
distribute NetShield.** This is an engineering inventory, not legal advice.

## .NET packages in use

| Component | Version | License | Notes |
|---|---|---|---|
| CommunityToolkit.Mvvm | 8.3.2 | MIT | |
| Microsoft.Extensions.Hosting / Http | 10.0.0 | MIT | |
| Microsoft.EntityFrameworkCore (Sqlite, SqlServer, Design) | 10.0.0 | MIT | `SqlServer` is referenced but unused today. |
| System.Security.Cryptography.Pkcs / Xml | 10.0.13 | MIT | Pinned to patched versions on purpose. |
| SQLitePCLRaw.bundle_e_sqlite3 | 3.0.5 | Apache-2.0 | SQLite itself is public domain. |
| Serilog.AspNetCore / Extensions.Hosting / Sinks.File | 9.0.0 / 9.0.0 / 6.0.0 | Apache-2.0 | |
| xunit, xunit.runner.visualstudio | 2.9.2 / 2.8.2 | Apache-2.0 | Test project only. |
| Microsoft.NET.Test.Sdk | 17.12.0 | MIT | Test project only. |
| **ClosedXML** (Excel export) | 0.105.1 | MIT | Added in 0.4.0. Verify the restore in the NuGet UI. |
| ClosedXML transitive packages | per ClosedXML | MIT (ClosedXML.Parser, DocumentFormat.OpenXml, ExcelNumberFormat, RBush.Signed) | Check with `dotnet list package --include-transitive` after restore. |
| **System.Security.Cryptography.ProtectedData** (stores the NVD key with Windows DPAPI) | 10.0.1 | MIT | Added in 0.8.0; no dependencies. |
| **Microsoft.Web.WebView2** (PDF export) | 1.0.2420.47 | Microsoft Software License Terms (the SDK package) | Added in 0.6.0. The WebView2 *Runtime* it drives is a separate Microsoft component already present on Windows 11 / current Edge; NetShield does not bundle it. Confirm the package licence in the NuGet UI. |
| **SixLabors.Fonts** | **1.0.0 (pinned)** | Apache-2.0 (1.x) | ClosedXML allows [1.0.0, 3.0.0). From 2.x this package uses the **Six Labors Split License** (commercial terms for larger companies), so it is pinned to 1.0.0 on purpose. Do not raise it without reading that licence. |
| FluentAssertions | 6.12.1 | Apache-2.0 | Test project only. **Do not upgrade to 8.x without reading its license: from 8.0 it is under a commercial license (free only for non-commercial use).** |

## Python engine packages in use

| Component | License | Notes |
|---|---|---|
| FastAPI | MIT | |
| Uvicorn | BSD-3-Clause | |
| Pydantic | MIT | |

**Removed in this release:** `python-nmap` (GPL-3.0-or-later) and `scapy` (GPL-2.0).
Nmap's XML output is now parsed with the Python standard library, and `scapy` was
never imported. Neither GPL package is a dependency any more, so shipping the
engine does not carry GPL source-offer obligations from them.

## External programs (NOT bundled; NetShield runs them as separate processes)

| Program | License | What it means for you |
|---|---|---|
| **Nmap** | Nmap Public Source License (NPSL; GPL-based with extra terms) | Free to use. **Redistributing Nmap inside your own installer, especially in a commercial or proprietary product, needs a separate Nmap OEM license.** Until you have one, have users install Nmap themselves. |
| **Npcap** (installed with Wireshark/Nmap) | Npcap license | The free edition is restricted to limited/personal use; **commercial use or redistribution generally requires an Npcap OEM license.** |
| **Wireshark / TShark** | GPL-2.0-or-later | Used only as an external command-line tool. Not bundled. |

## Data sources

* **NVD (National Vulnerability Database) API**: *This product uses data from the
  NVD API but is not endorsed or certified by the NVD.* This sentence appears in the
  app's CVE lookup status line and in generated reports. Optionally supply your own
  NVD API key through the `NETSHIELD_NVD_API_KEY` environment variable; keys are
  never stored by NetShield. Review NVD's current terms of use before commercial use.
* **CISA Known Exploited Vulnerabilities (KEV)**: used through NVD's own records
  (NVD marks KEV-listed CVEs); NetShield does not download CISA's catalog itself.
  Shown as "Known exploited" in the CVE grid and used to raise such a CVE to at least High.
* **FIRST EPSS** (Exploit Prediction Scoring System, `api.first.org`): queried for the
  CVEs found, to show a 30-day exploitation probability. Free to use; credit FIRST/EPSS
  (https://www.first.org/epss) wherever you publish its numbers, and re-check their
  current terms before commercial redistribution. If FIRST is unreachable, results are
  shown without EPSS.
* **Local cache**: NVD answers are cached for 24 hours in
  `%LocalAppData%\NetShield\cache\nvd-cache.json` (successful answers only).

## Planned dependencies: decide the license question BEFORE adding

| Component | License note |
|---|---|
| **QuestPDF** | **License changed on 6 July 2026 (license v3.0).** The Community tier is free for individuals, non-profits, open-source projects and organisations under US$1M annual revenue, but **publicly traded companies and public-sector bodies are not eligible regardless of revenue** and need a paid license. **Not used**: since 0.6.0 PDF export goes through WebView2 (`PrintToPdfAsync`), which avoids this licence. Keep it that way unless the audience is confirmed to be eligible. |
| Microsoft.Web.WebView2 (if used for PDF) | Microsoft's own license; the WebView2 *runtime* is a separate Microsoft redistributable. |
| OWASP ZAP (web checks) | Apache-2.0; run as an external process. |
| Greenbone Community Edition (external scanner) | GPL-2.0-or-later and others; run as separate containers/services, never linked or bundled. |
| python-gvm (if used) | GPL-3.0-or-later. **Check before adding it to a shipped engine**; calling Greenbone over its protocol from your own code is a safer pattern if redistribution matters. |
