using System.Diagnostics;
using System.IO;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using Microsoft.Win32;
using NetShield.Desktop.Converters;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

/// <summary>
/// Generates a self-contained HTML report rather than a PDF directly —
/// deliberately avoiding adding a PDF-generation library to keep this
/// project's dependency surface (and the risk of another NuGet version
/// mismatch) minimal. Any browser can open the resulting file and
/// "Print → Save as PDF" to get a PDF with zero extra setup. The CSS
/// includes @media print page-break rules so that export is clean.
/// </summary>
public partial class ReportsViewModel : ObservableObject
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly AuditLogService _auditLog;
    private readonly SettingsService _settingsService;

    public ReportsViewModel(IDbContextFactory<NetShieldDbContext> dbFactory, AuditLogService auditLog, SettingsService settingsService,
        NetShield.Application.IActivityTracker activity)
    {
        _activity = activity;
        _dbFactory = dbFactory;
        _auditLog = auditLog;
        _settingsService = settingsService;
    }

    [ObservableProperty] private string statusText = "Click Generate to build a report from your latest scan data.";
    [ObservableProperty] private bool isGenerating;

    [RelayCommand]
    private async Task ExportExcelAsync()
    {
        IsGenerating = true;
        using var activity = _activity.Begin("Excel export", null, "Collecting the latest findings and writing the workbook.", "report:excel");
        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync();

            var latestScan = await db.Scans
                .Where(s => s.Status == ScanStatus.Completed)
                .OrderByDescending(s => s.CompletedUtc)
                .FirstOrDefaultAsync();
            if (latestScan is null)
            {
                StatusText = "No completed scan found yet — run Network Discovery first.";
                return;
            }

            var network = await db.Networks.FirstOrDefaultAsync(n => n.Id == latestScan.NetworkId);
            var devices = await db.Devices.Where(d => d.NetworkId == latestScan.NetworkId).ToListAsync();
            var deviceIds = devices.Select(d => d.Id).ToList();
            var vulnerabilities = FindingStore.Dedupe(await db.Vulnerabilities.Where(v => deviceIds.Contains(v.DeviceId)).ToListAsync());
            var portRows = await db.ScanResults
                .Where(r => r.ScanId == latestScan.Id && r.Port != null)
                .Select(r => new { r.DeviceId, Port = r.Port!.Value }).ToListAsync();
            var portsByDevice = portRows.GroupBy(r => r.DeviceId)
                .ToDictionary(g => g.Key, g => g.Select(r => r.Port).Distinct().ToList());
            var risk = RiskScoringService.Calculate(vulnerabilities);
            var branding = await _settingsService.LoadAsync();

            var dialog = new SaveFileDialog
            {
                Filter = "Excel workbook (*.xlsx)|*.xlsx",
                FileName = $"netshield-report-{DateTime.Now:yyyyMMdd-HHmmss}.xlsx"
            };
            if (dialog.ShowDialog() != true)
            {
                StatusText = "Excel export cancelled.";
                return;
            }

            await using (var stream = File.Create(dialog.FileName))
            {
                ExcelWorkbookBuilder.Build(stream, new ExcelReportData(
                    network?.Subnet ?? "(unknown subnet)", latestScan.CompletedUtc, devices, portsByDevice,
                    vulnerabilities, risk, DateTime.Now, branding.OrganizationName, branding.AssessorName));
            }

            StatusText = $"Excel workbook saved to {dialog.FileName} ({devices.Count} devices, {vulnerabilities.Count} findings).";
            activity.Complete($"workbook saved ({devices.Count} devices, {vulnerabilities.Count} findings)");
            await _auditLog.RecordAsync("ExcelReportExported",
                $"{dialog.FileName} ({devices.Count} devices, {vulnerabilities.Count} findings, risk {risk.Score}/100).");

            Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusText = $"Excel export failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            IsGenerating = false;
        }
    }

    private record ReportBuild(string Html, int DeviceCount, int FindingCount, RiskBreakdown Risk);

    /// <summary>Loads the data and renders the HTML report (shared by the HTML and PDF exports).</summary>
    private async Task<ReportBuild?> BuildHtmlAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();

        var latestScan = await db.Scans
            .Where(s => s.Status == ScanStatus.Completed)
            .OrderByDescending(s => s.CompletedUtc)
            .FirstOrDefaultAsync();
        if (latestScan is null) return null;

        var network = await db.Networks.FirstOrDefaultAsync(n => n.Id == latestScan.NetworkId);
        var devices = await db.Devices.Where(d => d.NetworkId == latestScan.NetworkId).ToListAsync();
        var deviceIpById = devices.ToDictionary(d => d.Id, d => d.IpAddress);
        var deviceIds = devices.Select(d => d.Id).ToList();
        var allFindings = FindingStore.Dedupe(await db.Vulnerabilities.Where(v => deviceIds.Contains(v.DeviceId)).ToListAsync());
        // The report lists the ACTIVE findings; the score is calculated from all of them (closed ones are excluded by the scorer).
        var vulnerabilities = allFindings.Where(v => FindingStore.IsActive(v.Status)).ToList();
        var wifiAudits = await db.WifiAudits.Where(w => w.NetworkId == latestScan.NetworkId).ToListAsync();
        var risk = RiskScoringService.Calculate(allFindings);
        var branding = await _settingsService.LoadAsync();

        var html = BuildReportHtml(network?.Subnet ?? "(unknown subnet)", latestScan, devices,
            vulnerabilities, wifiAudits, risk, deviceIpById, branding.OrganizationName, branding.AssessorName,
            ReportLogo.TryLoadDataUri(branding.ReportLogoPath, out _));
        return new ReportBuild(html, devices.Count, vulnerabilities.Count, risk);
    }

    [RelayCommand]
    private async Task GenerateAsync()
    {
        IsGenerating = true;
        using var activity = _activity.Begin("HTML report", null, "Collecting the latest findings and writing the report.", "report:html");
        try
        {
            var build = await BuildHtmlAsync();
            if (build is null)
            {
                StatusText = "No completed scan found yet — run Network Discovery first.";
                return;
            }

            var dialog = new SaveFileDialog
            {
                Filter = "HTML report (*.html)|*.html",
                FileName = $"netshield-report-{DateTime.Now:yyyyMMdd-HHmmss}.html"
            };
            if (dialog.ShowDialog() != true)
            {
                StatusText = "Report generation cancelled.";
                return;
            }

            await File.WriteAllTextAsync(dialog.FileName, build.Html);
            StatusText = $"Report saved to {dialog.FileName}. Opening in your browser.";
            activity.Complete("HTML report saved");

            await _auditLog.RecordAsync("ReportGenerated", $"Generated report to {dialog.FileName} " +
                $"({build.DeviceCount} devices, {build.FindingCount} findings, risk {build.Risk.Score}/100).");

            Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusText = $"Report generation failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            IsGenerating = false;
        }
    }

    [RelayCommand]
    private async Task ExportPdfAsync()
    {
        IsGenerating = true;
        using var activity = _activity.Begin("PDF export", null, "Rendering the report with the Edge WebView2 engine and printing it to PDF.", "report:pdf");
        string? tempHtml = null;
        try
        {
            var build = await BuildHtmlAsync();
            if (build is null)
            {
                StatusText = "No completed scan found yet — run Network Discovery first.";
                return;
            }

            var dialog = new SaveFileDialog
            {
                Filter = "PDF report (*.pdf)|*.pdf",
                FileName = $"netshield-report-{DateTime.Now:yyyyMMdd-HHmmss}.pdf"
            };
            if (dialog.ShowDialog() != true)
            {
                StatusText = "PDF export cancelled.";
                return;
            }

            StatusText = "Creating the PDF...";
            tempHtml = Path.Combine(Path.GetTempPath(), $"netshield-report-{Guid.NewGuid():N}.html");
            await File.WriteAllTextAsync(tempHtml, build.Html);

            var ok = await PdfExporter.HtmlFileToPdfAsync(tempHtml, dialog.FileName);
            if (!ok)
            {
                StatusText = "The PDF could not be created. You can still use Generate Report and print it to PDF from the browser.";
                activity.Complete("the PDF could not be created", false);
                return;
            }

            StatusText = $"PDF saved to {dialog.FileName} ({build.DeviceCount} devices, {build.FindingCount} findings).";
            activity.Complete($"PDF saved ({build.DeviceCount} devices, {build.FindingCount} findings)");
            await _auditLog.RecordAsync("PdfReportExported",
                $"{dialog.FileName} ({build.DeviceCount} devices, {build.FindingCount} findings, risk {build.Risk.Score}/100).");
            Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Microsoft.Web.WebView2.Core.WebView2RuntimeNotFoundException)
        {
            StatusText = "PDF export needs the Microsoft Edge WebView2 Runtime, which was not found. Install it from Microsoft, " +
                         "or use Generate Report and print the page to PDF from any browser.";
        }
        catch (Exception ex)
        {
            StatusText = $"PDF export failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            if (tempHtml is not null)
            {
                try { File.Delete(tempHtml); } catch (IOException) { /* a leftover temp file is harmless */ }
            }
            IsGenerating = false;
        }
    }

    private static string BuildReportHtml(
        string subnet, ScanEntity scan, List<DeviceEntity> devices, List<VulnerabilityEntity> vulnerabilities,
        List<WifiAuditEntity> wifiAudits, RiskBreakdown risk, Dictionary<Guid, string> deviceIpById,
        string organizationName = "", string assessorName = "", string? logoDataUri = null)
    {
        var sb = new StringBuilder();
        sb.Append("""
        <!DOCTYPE html>
        <html><head><meta charset="utf-8"><title>NetShield Security Report</title><link rel="icon" href="__NETSHIELD_ICON__">
        <style>
          :root { --accent: #2E9E6E; --critical: #c0392b; --high: #d35400; --medium: #b7950b; --low: #27ae60; }
          body { font-family: 'Segoe UI', Arial, sans-serif; max-width: 960px; margin: 0 auto; color: #1a1a1a; line-height: 1.5; }
          .cover { padding: 64px 48px 40px; border-bottom: 4px solid var(--accent); }
          .cover h1 { font-size: 32px; margin: 0 0 8px; color: #16161c; }
          .cover .subtitle { color: #555; font-size: 15px; }
          .content { padding: 0 48px 48px; }
          h2 { border-bottom: 2px solid var(--accent); padding-bottom: 6px; margin-top: 40px; font-size: 20px; page-break-after: avoid; }
          table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; }
          th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e3e3e3; font-size: 13px; vertical-align: top; }
          th { background: #f4f4f4; font-weight: 600; }
          tr { page-break-inside: avoid; }
          .score-box { display: flex; align-items: center; gap: 24px; padding: 20px 28px; border-radius: 10px;
                       background: #f6f7f6; border: 1px solid #e3e3e3; margin: 16px 0; }
          .score { font-size: 42px; font-weight: 700; min-width: 140px; }
          .score.grade-A, .score.grade-B { color: var(--low); }
          .score.grade-C { color: var(--medium); }
          .score.grade-D, .score.grade-F { color: var(--critical); }
          .critical { color: var(--critical); font-weight: 600; } .high { color: var(--high); font-weight: 600; }
          .medium { color: var(--medium); font-weight: 600; } .low { color: var(--low); font-weight: 600; }
          .meta { color: #666; font-size: 12.5px; }
          .summary-grid { display: flex; gap: 16px; margin: 16px 0 24px; }
          .summary-tile { flex: 1; background: #f6f7f6; border: 1px solid #e3e3e3; border-radius: 8px; padding: 14px; text-align: center; }
          .summary-tile .n { font-size: 26px; font-weight: 700; display: block; }
          .summary-tile .label { font-size: 11px; color: #666; text-transform: uppercase; letter-spacing: 0.04em; }
          .findings { table-layout: fixed; }
          .findings td:nth-child(1), .findings td:nth-child(2) { white-space: nowrap; }
          .findings td, .findings th { font-size: 12px; }
          .findings th:nth-child(1), .findings th:nth-child(2) { white-space: nowrap; }
          .findings th, .findings td { word-wrap: break-word; overflow-wrap: anywhere; }
          .footer { margin-top: 48px; padding-top: 16px; border-top: 1px solid #e3e3e3; }
          thead { display: table-header-group; }          /* the header row repeats on every printed page */
          thead tr { page-break-after: avoid; }           /* and is never left alone at the bottom of a page */
          .summary-grid, .score-box { page-break-inside: avoid; }
          @media print {
            body { max-width: none; }
            .cover { page-break-after: auto; } /* it forced a nearly empty first page */
            h2 { page-break-before: auto; }
          }
        </style></head><body>
        """);
        sb.Replace("__NETSHIELD_ICON__", NetShield.Agent.BrandLogo.DataUri); // the head above is a plain (not interpolated) raw string

        // --- Cover section ---
        sb.Append("<div class='cover'>");
        sb.Append("<h1>NetShield Security Assessment Report</h1>");
        // The person's own logo when they chose one (Configuration), otherwise the NetShield logo.
        sb.Append($"<img src='{logoDataUri ?? NetShield.Agent.BrandLogo.DataUri}' alt='Logo' style='float:right;max-height:64px;max-width:220px' />");
        if (!string.IsNullOrWhiteSpace(organizationName) || !string.IsNullOrWhiteSpace(assessorName))
            sb.Append("<div class='subtitle'>" +
                      (string.IsNullOrWhiteSpace(organizationName) ? "" : $"Organization: {EscapeHtml(organizationName)}<br/>") +
                      (string.IsNullOrWhiteSpace(assessorName) ? "" : $"Assessor: {EscapeHtml(assessorName)}") + "</div>");
        sb.Append($"<div class='subtitle'>Network: {EscapeHtml(subnet)}<br/>" +
                   $"Scan completed: {scan.CompletedUtc.ToLocal():f} &nbsp;•&nbsp; Report generated: {DateTime.Now:f}</div>");
        sb.Append(BuildSeverityChartSvg(risk));
        sb.Append("</div>");

        sb.Append("<div class='content'>");

        // --- Executive summary ---
        sb.Append("<h2>Executive Summary</h2>");
        sb.Append($"<div class='score-box'><div class='score grade-{risk.Grade}'>{risk.Score}/100<div style='font-size:16px;font-weight:600'>Grade {risk.Grade}</div></div>" +
                   $"<div class='meta'>{EscapeHtml(risk.Explanation)}</div></div>");
        sb.Append("<div class='summary-grid'>");
        sb.Append($"<div class='summary-tile'><span class='n'>{devices.Count(d => d.IsOnline)}</span><span class='label'>Devices Seen</span></div>");
        sb.Append($"<div class='summary-tile'><span class='n critical'>{risk.CriticalCount}</span><span class='label'>Critical</span></div>");
        sb.Append($"<div class='summary-tile'><span class='n high'>{risk.HighCount}</span><span class='label'>High</span></div>");
        sb.Append($"<div class='summary-tile'><span class='n medium'>{risk.MediumCount}</span><span class='label'>Medium</span></div>");
        sb.Append($"<div class='summary-tile'><span class='n low'>{risk.LowCount}</span><span class='label'>Low</span></div>");
        sb.Append("</div>");

        // --- Device inventory ---
        var seenCount = devices.Count(d => d.IsOnline);
        sb.Append("<h2>Device Inventory</h2>");
        if (seenCount != devices.Count)
            sb.Append($"<p class='meta'>{devices.Count} device(s) are known on this network; {seenCount} answered in the latest scan. " +
                      "The others were seen before but not this time.</p>");
        sb.Append("<table><tr><th>IP Address</th><th>Hostname</th><th>MAC Address</th><th>Manufacturer</th><th>Latest scan</th></tr>");
        foreach (var d in devices.OrderBy(d => string.Join('.', d.IpAddress.Split('.').Select(part => part.PadLeft(3, '0')))))
        {
            var maker = d.Manufacturer ?? (NetShield.ScanOrchestration.LocalAdapterLookup.IsLocallyAdministered(d.MacAddress)
                ? NetShield.ScanOrchestration.LocalAdapterLookup.RandomizedMacLabel : null);
            sb.Append($"<tr><td>{EscapeHtml(d.IpAddress)}</td><td>{EscapeHtml(d.Hostname ?? "—")}</td>" +
                      $"<td>{EscapeHtml(d.MacAddress ?? "—")}</td><td>{EscapeHtml(maker ?? "—")}</td>" +
                      $"<td>{(d.IsOnline ? "Seen" : "Not seen")}</td></tr>");
        }
        sb.Append("</table>");

        // --- Wi-Fi audit ---
        sb.Append("<h2>Wi-Fi Security Audit</h2>");
        if (wifiAudits.Count == 0)
        {
            sb.Append("<p class='meta'>No Wi-Fi audit data for this network yet.</p>");
        }
        else
        {
            sb.Append("<table><tr><th>SSID</th><th>Encryption</th><th>Signal %</th><th>Findings</th></tr>");
            foreach (var w in wifiAudits)
                sb.Append($"<tr><td>{EscapeHtml(w.Ssid)}</td><td>{EscapeHtml(w.Encryption)}</td>" +
                           $"<td>{w.SignalStrengthPercent}</td><td>{EscapeHtml(string.Join("; ", w.Findings))}</td></tr>");
            sb.Append("</table>");
        }

        // --- Vulnerability findings ---
        sb.Append("<h2>Vulnerability Findings</h2>");
        if (vulnerabilities.Count == 0)
        {
            sb.Append("<p class='meta'>No findings recorded for this network.</p>");
        }
        else
        {
            sb.Append("<table class='findings'><colgroup><col style='width:13%'/><col style='width:10%'/><col style='width:13%'/>" +
                      "<col style='width:26%'/><col style='width:11%'/><col style='width:27%'/></colgroup>" +
                      "<tr><th>Device IP</th><th>Severity</th><th>CVE</th><th>Description</th><th>Basis</th><th>Remediation</th></tr>");
            foreach (var v in vulnerabilities.OrderBy(v => deviceIpById.GetValueOrDefault(v.DeviceId)).ThenByDescending(v => v.Severity))
                sb.Append($"<tr><td>{EscapeHtml(deviceIpById.GetValueOrDefault(v.DeviceId, "—"))}</td>" +
                           $"<td class='{v.Severity.ToString().ToLowerInvariant()}'>{v.Severity}</td>" +
                           $"<td>{EscapeHtml(v.CveId ?? "—")}</td><td>{EscapeHtml(v.Description)}</td>" +
                           $"<td class='meta'>{EscapeHtml(ReportText.ShortBasis(v.ConfidenceLevel))}</td><td>{EscapeHtml(v.Remediation ?? "—")}</td></tr>");
            sb.Append("</table>");
            sb.Append("<p class='meta'><b>Basis.</b> <i>Heuristic</i>: based on a port being open (or an observation about it); it does not confirm " +
                      "the service is misconfigured or unpatched. <i>NVD CPE match</i>: the exact product and version match a published CVE. " +
                      "<i>NVD keyword match</i>: a lead found by keyword search; verify before acting (not counted in the score).</p>");
        }

        sb.Append("<div class='footer meta'>Generated by NetShield. Heuristic findings indicate the port/protocol being open, " +
                   "not a confirmed exploit. CVE matches are labelled by how they were found, and keyword-only matches are not scored — " +
                   "verify applicability before remediating. This report reflects a point-in-time scan and should be " +
                   "re-run periodically to track changes. CVE data comes from the NVD API; this product is not endorsed or certified by the NVD.</div>");
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    /// Simple horizontal bar chart as inline SVG — no chart library needed,
    /// renders identically in every browser and in the printed/PDF output.
    private static string BuildSeverityChartSvg(RiskBreakdown risk)
    {
        var bars = new (string Label, int Count, string Color)[]
        {
            ("Critical", risk.CriticalCount, "#c0392b"),
            ("High", risk.HighCount, "#d35400"),
            ("Medium", risk.MediumCount, "#b7950b"),
            ("Low", risk.LowCount, "#27ae60"),
        };
        var max = Math.Max(1, bars.Max(b => b.Count));
        const int chartWidth = 500, barHeight = 22, gap = 10, labelWidth = 70;

        var svg = new StringBuilder();
        svg.Append($"<svg width='{chartWidth}' height='{bars.Length * (barHeight + gap)}' style='margin-top:20px' role='img' aria-label='Findings by severity'>");
        for (var i = 0; i < bars.Length; i++)
        {
            var (label, count, color) = bars[i];
            var y = i * (barHeight + gap);
            var barMaxWidth = chartWidth - labelWidth - 40;
            var barWidth = count == 0 ? 0 : Math.Max(4, (int)(barMaxWidth * (count / (double)max)));
            svg.Append($"<text x='0' y='{y + barHeight - 6}' font-size='13' fill='#333'>{label}</text>");
            svg.Append($"<rect x='{labelWidth}' y='{y}' width='{barWidth}' height='{barHeight}' fill='{color}' rx='3' />");
            svg.Append($"<text x='{labelWidth + barWidth + 8}' y='{y + barHeight - 6}' font-size='13' fill='#333'>{count}</text>");
        }
        svg.Append("</svg>");
        return svg.ToString();
    }

    private static string EscapeHtml(string s) => System.Net.WebUtility.HtmlEncode(s);
}
