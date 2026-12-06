using ClosedXML.Excel;
using NetShield.Application;
using NetShield.Domain.Entities;

namespace NetShield.RiskAssessment;

public record ExcelReportData(
    string Subnet,
    DateTime? ScanCompletedUtc,
    List<DeviceEntity> Devices,
    Dictionary<Guid, List<int>> OpenPortsByDevice,
    List<VulnerabilityEntity> Findings,
    RiskBreakdown Risk,
    DateTime GeneratedLocal,
    string? OrganizationName = null,
    string? AssessorName = null);

/// <summary>
/// Builds the .xlsx export (Summary, Devices, Findings). Every text cell goes through
/// <see cref="SpreadsheetSafe"/> so banner/hostname text from the network cannot become a formula.
/// Column widths are set explicitly rather than auto-fitted (auto-fit needs font metrics that
/// are not guaranteed on every machine).
/// </summary>
public static class ExcelWorkbookBuilder
{
    private const string NvdNotice =
        "CVE data comes from the NVD API; this product is not endorsed or certified by the NVD.";

    public static void Build(Stream output, ExcelReportData data)
    {
        using var workbook = new XLWorkbook();
        BuildSummary(workbook.Worksheets.Add("Summary"), data);
        BuildDevices(workbook.Worksheets.Add("Devices"), data);
        BuildFindings(workbook.Worksheets.Add("Findings"), data);
        workbook.SaveAs(output);
    }

    private static void BuildSummary(IXLWorksheet sheet, ExcelReportData d)
    {
        sheet.Cell(1, 1).Value = "NetShield — security assessment";
        sheet.Cell(1, 1).Style.Font.Bold = true;
        sheet.Cell(1, 1).Style.Font.FontSize = 16;

        var rows = new List<(string Label, string Value)>();
        if (!string.IsNullOrWhiteSpace(d.OrganizationName)) rows.Add(("Organization", d.OrganizationName!));
        if (!string.IsNullOrWhiteSpace(d.AssessorName)) rows.Add(("Assessor", d.AssessorName!));
        rows.AddRange(new (string Label, string Value)[]
        {
            ("Network", d.Subnet),
            ("Scan completed", d.ScanCompletedUtc is { } done ? UtcTime.ToLocal(done).ToString("yyyy-MM-dd HH:mm") : "(unknown)"),
            ("Report generated", d.GeneratedLocal.ToString("yyyy-MM-dd HH:mm")),
            ("Devices seen in the latest scan", $"{d.Devices.Count(x => x.IsOnline)} (of {d.Devices.Count} known on this network)"),
            ("Findings", d.Findings.Count.ToString()),
            ("Risk score (100 = best)", $"{d.Risk.Score} ({d.Risk.Grade})"),
            ("Critical / High / Medium / Low", $"{d.Risk.CriticalCount} / {d.Risk.HighCount} / {d.Risk.MediumCount} / {d.Risk.LowCount}"),
        });
        var row = 3;
        foreach (var (label, value) in rows)
        {
            sheet.Cell(row, 1).Value = label;
            sheet.Cell(row, 1).Style.Font.Bold = true;
            sheet.Cell(row, 2).Value = SpreadsheetSafe.Neutralize(value);
            row++;
        }

        sheet.Cell(row + 1, 1).Value = "How the score works";
        sheet.Cell(row + 1, 1).Style.Font.Bold = true;
        sheet.Cell(row + 2, 1).Value = SpreadsheetSafe.Neutralize(d.Risk.Explanation);
        sheet.Range(row + 2, 1, row + 2, 2).Merge().Style.Alignment.WrapText = true;
        sheet.Row(row + 2).Height = 60;

        sheet.Cell(row + 4, 1).Value = NvdNotice;
        sheet.Cell(row + 4, 1).Style.Font.Italic = true;

        sheet.Column(1).Width = 34;
        sheet.Column(2).Width = 70;
    }

    private static void BuildDevices(IXLWorksheet sheet, ExcelReportData d)
    {
        var headers = new[] { "IP address", "Hostname", "MAC", "Manufacturer", "Online", "Open ports", "Open port numbers", "First seen", "Last seen" };
        WriteHeader(sheet, headers);

        var r = 2;
        foreach (var device in d.Devices.OrderBy(x => IpOrder(x.IpAddress)))
        {
            var ports = d.OpenPortsByDevice.GetValueOrDefault(device.Id) ?? new List<int>();
            sheet.Cell(r, 1).Value = SpreadsheetSafe.Neutralize(device.IpAddress);
            sheet.Cell(r, 2).Value = SpreadsheetSafe.Neutralize(device.Hostname);
            sheet.Cell(r, 3).Value = SpreadsheetSafe.Neutralize(device.MacAddress);
            sheet.Cell(r, 4).Value = SpreadsheetSafe.Neutralize(device.Manufacturer);
            sheet.Cell(r, 5).Value = device.IsOnline ? "Yes" : "No";
            sheet.Cell(r, 6).Value = ports.Count;
            sheet.Cell(r, 7).Value = string.Join(", ", ports.OrderBy(p => p));
            sheet.Cell(r, 8).Value = UtcTime.ToLocal(device.FirstSeenUtc).ToString("yyyy-MM-dd HH:mm");
            sheet.Cell(r, 9).Value = UtcTime.ToLocal(device.LastSeenUtc).ToString("yyyy-MM-dd HH:mm");
            r++;
        }

        Finish(sheet, headers.Length, r - 1, new double[] { 16, 26, 20, 24, 8, 11, 28, 18, 18 });
    }

    private static void BuildFindings(IXLWorksheet sheet, ExcelReportData d)
    {
        var headers = new[] { "Severity", "Device IP", "CVE", "CVSS", "Finding", "Confidence", "Remediation", "Status", "First detected", "Status note" };
        WriteHeader(sheet, headers);

        var ipById = d.Devices.ToDictionary(x => x.Id, x => x.IpAddress);
        var r = 2;
        foreach (var f in d.Findings.OrderByDescending(x => x.Severity).ThenBy(x => ipById.GetValueOrDefault(x.DeviceId) is { } ip ? IpOrder(ip) : string.Empty))
        {
            sheet.Cell(r, 1).Value = f.Severity.ToString();
            sheet.Cell(r, 1).Style.Fill.BackgroundColor = SeverityColor(f.Severity);
            sheet.Cell(r, 2).Value = SpreadsheetSafe.Neutralize(ipById.GetValueOrDefault(f.DeviceId));
            sheet.Cell(r, 3).Value = SpreadsheetSafe.Neutralize(f.CveId);
            if (f.CvssScore.HasValue) sheet.Cell(r, 4).Value = f.CvssScore.Value;
            sheet.Cell(r, 5).Value = SpreadsheetSafe.Neutralize(f.Description);
            sheet.Cell(r, 6).Value = SpreadsheetSafe.Neutralize(f.ConfidenceLevel);
            sheet.Cell(r, 7).Value = SpreadsheetSafe.Neutralize(f.Remediation);
            sheet.Cell(r, 8).Value = f.Status.ToString();
            sheet.Cell(r, 9).Value = UtcTime.ToLocal(f.FirstDetectedUtc).ToString("yyyy-MM-dd HH:mm");
            sheet.Cell(r, 10).Value = SpreadsheetSafe.Neutralize(f.StatusNote);
            r++;
        }

        sheet.Cell(r + 1, 1).Value = NvdNotice;
        sheet.Cell(r + 1, 1).Style.Font.Italic = true;

        Finish(sheet, headers.Length, r - 1, new double[] { 11, 16, 16, 8, 70, 50, 50, 15, 18, 40 });
        sheet.Range(2, 5, Math.Max(2, r - 1), 7).Style.Alignment.WrapText = true;
        sheet.Range(2, 10, Math.Max(2, r - 1), 10).Style.Alignment.WrapText = true;
        sheet.Range(2, 1, Math.Max(2, r - 1), headers.Length).Style.Alignment.Vertical = XLAlignmentVerticalValues.Top;
    }

    private static void WriteHeader(IXLWorksheet sheet, string[] headers)
    {
        for (var c = 0; c < headers.Length; c++)
        {
            var cell = sheet.Cell(1, c + 1);
            cell.Value = headers[c];
            cell.Style.Font.Bold = true;
            cell.Style.Fill.BackgroundColor = XLColor.FromHtml("#DDE7F0");
        }
    }

    private static void Finish(IXLWorksheet sheet, int columns, int lastRow, double[] widths)
    {
        for (var c = 0; c < columns; c++) sheet.Column(c + 1).Width = widths[c];
        sheet.SheetView.FreezeRows(1);
        if (lastRow >= 1) sheet.Range(1, 1, Math.Max(1, lastRow), columns).SetAutoFilter();
    }

    private static XLColor SeverityColor(Severity s) => s switch
    {
        Severity.Critical => XLColor.FromHtml("#F4B6B8"),
        Severity.High => XLColor.FromHtml("#F9D7A0"),
        Severity.Medium => XLColor.FromHtml("#F7EBA0"),
        Severity.Low => XLColor.FromHtml("#BFEBD3"),
        _ => XLColor.NoColor,
    };

    private static string IpOrder(string ip) => string.Join('.', ip.Split('.').Select(p => p.PadLeft(3, '0')));
}
