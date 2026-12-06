using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetShield.Domain.Entities;

namespace NetShield.Agent;

public static class AgentReport
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string ToJson(AssessmentResult result) => JsonSerializer.Serialize(result, JsonOptions);

    private static string E(string? text) => WebUtility.HtmlEncode(text ?? string.Empty);

    /// <summary>A self-contained HTML page (no scripts, no external resources). Everything that came from the machine
    /// (program names, publishers) is HTML-encoded, because a program can name itself anything.</summary>
    public static string ToHtml(AssessmentResult r)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>NetShield Agent report</title><link rel='icon' href='" + BrandLogo.DataUri + "'><style>")
          .Append("body{font-family:'Segoe UI',Arial,sans-serif;max-width:980px;margin:0 auto;padding:24px;color:#1a1a1a;line-height:1.45}")
          .Append("h1{margin:0 0 4px}h2{border-bottom:2px solid #2E9E6E;padding-bottom:4px;margin-top:32px}")
          .Append("table{width:100%;border-collapse:collapse;margin:8px 0 16px;table-layout:fixed}")
          .Append("th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e3e3e3;font-size:13px;vertical-align:top;overflow-wrap:anywhere}")
          .Append("th{background:#f4f4f4}.meta{color:#666;font-size:12.5px}.score{font-size:40px;font-weight:700}")
          .Append(".Critical{color:#c0392b;font-weight:600}.High{color:#d35400;font-weight:600}.Medium{color:#b7950b;font-weight:600}.Low{color:#27ae60;font-weight:600}")
          .Append(".Fail{color:#c0392b;font-weight:600}.Pass{color:#27ae60}.Unknown{color:#888}")
          // Printing / saving as PDF: repeat table headers on each page, never split a row, and no stray margins.
          .Append("thead{display:table-header-group}tr{page-break-inside:avoid}h2{page-break-after:avoid}")
          .Append("@media print{body{max-width:none;padding:0}}")
          .Append("</style></head><body>");

        sb.Append("<img src='" + BrandLogo.DataUri + "' alt='NetShield' style='float:right;width:56px;height:56px'>");
        sb.Append("<h1>NetShield Agent: host assessment</h1>");
        sb.Append($"<div class='meta'>{E(r.Host.MachineName)} &middot; {E(r.Host.OsDescription)} &middot; {E(r.Host.Architecture)} &middot; ")
          .Append($"run as {E(r.Host.UserName)} ({(r.Host.Elevated ? "Administrator" : "standard user")}) &middot; ")
          .Append($"{UtcTimeText(r.StartedUtc)} &middot; agent {E(r.ToolVersion)}</div>");

        sb.Append($"<h2>Summary</h2><div class='score'>{r.Risk.Score}/100 <span style='font-size:20px'>Grade {E(r.Risk.Grade)}</span></div>");
        sb.Append($"<p class='meta'>{E(r.Risk.Explanation)}</p>");

        sb.Append("<h2>Findings</h2>");
        if (r.Findings.Count == 0) sb.Append("<p>No findings were raised by the checks this version performs (see &ldquo;What was not checked&rdquo;).</p>");
        else
        {
            sb.Append("<table><colgroup><col style='width:9%'/><col style='width:13%'/><col style='width:30%'/><col style='width:25%'/><col style='width:23%'/></colgroup>")
              .Append("<tr><th>Severity</th><th>Source</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr>");
            foreach (var f in r.Findings)
                sb.Append($"<tr><td class='{f.Severity}'>{f.Severity}</td><td>{E(f.Source)}</td><td>{E(f.Title)}</td><td>{E(f.Evidence)}</td><td>{E(f.Remediation)}</td></tr>");
            sb.Append("</table>");
        }

        sb.Append("<h2>Configuration checks</h2><table><tr><th style='width:12%'>Result</th><th style='width:40%'>Check</th><th>Evidence</th></tr>");
        foreach (var c in r.PostureChecks)
            sb.Append($"<tr><td class='{c.Status}'>{c.Status}</td><td>{E(c.Title)}</td><td>{E(c.Evidence)}</td></tr>");
        sb.Append("</table>");

        sb.Append($"<h2>Listening ports ({r.ListeningPorts.Count})</h2><table><tr><th style='width:10%'>Protocol</th><th style='width:10%'>Port</th><th>Address</th><th style='width:20%'>Reachable from</th><th style='width:26%'>Program</th></tr>");
        foreach (var p in r.ListeningPorts)
            sb.Append($"<tr><td>{E(p.Protocol)}</td><td>{p.Port}</td><td>{E(p.Address)}</td><td>{E(p.Scope)}</td><td>{E(p.Process is null ? "" : p.ProcessId is int pid ? $"{p.Process} (PID {pid})" : p.Process)}</td></tr>");
        sb.Append("</table>");

        sb.Append($"<h2>Installed software ({r.Software.Count})</h2><table><tr><th>Name</th><th style='width:20%'>Version</th><th style='width:28%'>Publisher</th></tr>");
        foreach (var s in r.Software)
            sb.Append($"<tr><td>{E(s.Name)}</td><td>{E(s.Version)}</td><td>{E(s.Publisher)}</td></tr>");
        sb.Append("</table>");

        sb.Append("<h2>What was not checked</h2><ul>");
        foreach (var note in r.NotChecked) sb.Append($"<li>{E(note)}</li>");
        sb.Append("</ul>");

        sb.Append("<p class='meta'>Read-only assessment of this machine. Findings from open ports indicate exposure, not a confirmed exploit. ")
          .Append("A clean result covers only the checks listed above.</p></body></html>");
        return sb.ToString();
    }

    private static string UtcTimeText(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm");
}
