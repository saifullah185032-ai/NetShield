using ClosedXML.Excel;
using FluentAssertions;
using NetShield.Application;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Scanner.Services;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class DeviceTrackerTests
{
    private static HashSet<string> Set(params string[] ips) => new(ips);

    [Fact]
    public void Unchanged_network_reports_nothing()
    {
        var tracker = new DeviceTracker();
        tracker.Seed(Set("10.0.0.1", "10.0.0.2"));

        var r = tracker.Update(Set("10.0.0.1", "10.0.0.2"));

        r.NewIps.Should().BeEmpty();
        r.MissingIps.Should().BeEmpty();
        r.ReturnedIps.Should().BeEmpty();
    }

    [Fact]
    public void A_device_never_seen_before_is_new()
    {
        var tracker = new DeviceTracker();
        tracker.Seed(Set("10.0.0.1"));

        tracker.Update(Set("10.0.0.1", "10.0.0.7")).NewIps.Should().Equal("10.0.0.7");
    }

    [Fact]
    public void A_device_is_only_missing_after_two_consecutive_misses_and_is_reported_once()
    {
        var tracker = new DeviceTracker(missesBeforeMissing: 2);
        tracker.Seed(Set("10.0.0.1", "10.0.0.2"));

        tracker.Update(Set("10.0.0.1")).MissingIps.Should().BeEmpty("one missed scan is not enough");
        tracker.Update(Set("10.0.0.1")).MissingIps.Should().Equal("10.0.0.2");
        tracker.Update(Set("10.0.0.1")).MissingIps.Should().BeEmpty("already reported");
    }

    [Fact]
    public void A_device_that_flaps_never_reaches_the_threshold()
    {
        var tracker = new DeviceTracker(2);
        tracker.Seed(Set("10.0.0.1", "10.0.0.2"));

        tracker.Update(Set("10.0.0.1"));                                   // miss 1
        tracker.Update(Set("10.0.0.1", "10.0.0.2"));                       // answers: counter resets
        tracker.Update(Set("10.0.0.1")).MissingIps.Should().BeEmpty();     // miss 1 again, not 2
    }

    [Fact]
    public void A_device_that_comes_back_after_being_declared_missing_is_returned_not_new()
    {
        var tracker = new DeviceTracker(2);
        tracker.Seed(Set("10.0.0.1", "10.0.0.2"));
        tracker.Update(Set("10.0.0.1"));
        tracker.Update(Set("10.0.0.1"));

        var r = tracker.Update(Set("10.0.0.1", "10.0.0.2"));

        r.ReturnedIps.Should().Equal("10.0.0.2");
        r.NewIps.Should().BeEmpty();
    }

    [Fact]
    public void Threshold_of_one_reports_immediately()
    {
        var tracker = new DeviceTracker(1);
        tracker.Seed(Set("10.0.0.1", "10.0.0.2"));

        tracker.Update(Set("10.0.0.1")).MissingIps.Should().Equal("10.0.0.2");
    }
}

public class ScanComparerTests
{
    private static ScanDeviceSnapshot Dev(string ip, params (int Port, string Service)[] ports) =>
        new(ip, null, null, ports.ToDictionary(p => p.Port, p => p.Service));

    private static ScanSnapshot Snap(params ScanDeviceSnapshot[] devices) =>
        new(Guid.NewGuid(), DateTime.UtcNow, devices.ToList());

    private static readonly VulnerabilityAnalyzer Analyzer = new();

    [Fact]
    public void Closing_telnet_is_a_resolved_critical_finding_and_raises_the_score_by_25()
    {
        var before = Snap(Dev("192.168.1.1", (23, "telnet"), (80, "http")), Dev("192.168.1.9", (445, "microsoft-ds")));
        var after = Snap(Dev("192.168.1.1", (80, "http")), Dev("192.168.1.9", (445, "microsoft-ds")));

        var r = ScanComparer.Compare(before, after, Analyzer);

        r.ClosedPorts.Should().ContainSingle(p => p.Ip == "192.168.1.1" && p.Port == 23);
        r.ResolvedFindings.Should().ContainSingle(f => f.Port == 23 && f.Severity == Severity.Critical);
        r.NewFindings.Should().BeEmpty();
        (r.ScoreAfter - r.ScoreBefore).Should().Be(25);
    }

    [Fact]
    public void A_newly_opened_risky_port_is_a_new_finding_and_lowers_the_score()
    {
        var before = Snap(Dev("192.168.1.5", (80, "http")));
        var after = Snap(Dev("192.168.1.5", (80, "http"), (3389, "ms-wbt-server")));

        var r = ScanComparer.Compare(before, after, Analyzer);

        r.OpenedPorts.Should().ContainSingle(p => p.Port == 3389);
        r.NewFindings.Should().ContainSingle(f => f.Port == 3389 && f.Severity == Severity.Medium);
        r.ScoreAfter.Should().BeLessThan(r.ScoreBefore);
    }

    [Fact]
    public void New_and_gone_devices_and_changed_services_are_reported()
    {
        var before = Snap(Dev("192.168.1.9", (22, "ssh OpenSSH 7.4")), Dev("192.168.1.16"));
        var after = Snap(Dev("192.168.1.9", (22, "ssh OpenSSH 9.6")), Dev("192.168.1.24"));

        var r = ScanComparer.Compare(before, after, Analyzer);

        r.NewDevices.Should().Equal("192.168.1.24");
        r.GoneDevices.Should().Equal("192.168.1.16");
        r.ChangedServices.Should().ContainSingle(c => c.Port == 22 && c.Before.Contains("7.4") && c.After.Contains("9.6"));
    }

    [Fact]
    public void Identical_scans_have_no_changes()
    {
        var a = Snap(Dev("192.168.1.1", (21, "ftp"), (80, "http")));
        var b = Snap(Dev("192.168.1.1", (21, "ftp"), (80, "http")));

        var r = ScanComparer.Compare(a, b, Analyzer);

        r.HasChanges.Should().BeFalse();
        r.ScoreAfter.Should().Be(r.ScoreBefore);
    }

    [Fact]
    public void Device_lists_sort_numerically_so_dot_9_comes_before_dot_10()
    {
        var before = Snap();
        var after = Snap(Dev("192.168.1.10"), Dev("192.168.1.9"), Dev("192.168.1.100"));

        ScanComparer.Compare(before, after, Analyzer).NewDevices
            .Should().Equal("192.168.1.9", "192.168.1.10", "192.168.1.100");
    }
}

public class SpreadsheetSafeTests
{
    [Theory]
    [InlineData("=HYPERLINK(\"http://evil\")", "'=HYPERLINK(\"http://evil\")")]
    [InlineData("+1+1", "'+1+1")]
    [InlineData("-2+3", "'-2+3")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("\t=cmd", "'\t=cmd")]
    [InlineData("router.lan", "router.lan")]
    [InlineData("192.168.1.1", "192.168.1.1")]
    [InlineData("a=b", "a=b")]                  // only a LEADING character is dangerous
    [InlineData("", "")]
    [InlineData(null, "")]
    public void Only_text_that_could_start_a_formula_is_neutralised(string? input, string expected)
    {
        SpreadsheetSafe.Neutralize(input).Should().Be(expected);
    }
}

public class ExcelWorkbookBuilderTests
{
    private static ExcelReportData Data(string hostname = "router.lan", string description = "SMB is exposed")
    {
        var device = new DeviceEntity { IpAddress = "192.168.1.9", Hostname = hostname, MacAddress = "AA:BB:CC:DD:EE:FF", IsOnline = true };
        var finding = new VulnerabilityEntity
        {
            DeviceId = device.Id, Severity = Severity.Medium, Description = description,
            ConfidenceLevel = "Heuristic", Remediation = "Disable SMBv1", CveId = null,
        };
        var findings = new List<VulnerabilityEntity> { finding };
        return new ExcelReportData("192.168.1.0/24", DateTime.UtcNow, new List<DeviceEntity> { device },
            new Dictionary<Guid, List<int>> { [device.Id] = new() { 445, 135 } },
            findings, RiskScoringService.Calculate(findings), DateTime.Now);
    }

    private static XLWorkbook Open(ExcelReportData data)
    {
        var stream = new MemoryStream();
        ExcelWorkbookBuilder.Build(stream, data);
        stream.Position = 0;
        return new XLWorkbook(stream);
    }

    [Fact]
    public void Workbook_has_the_three_sheets_with_the_expected_content()
    {
        using var wb = Open(Data());

        wb.Worksheets.Select(w => w.Name).Should().Equal("Summary", "Devices", "Findings");
        var devices = wb.Worksheet("Devices");
        devices.Cell(1, 1).GetString().Should().Be("IP address");
        devices.Cell(2, 1).GetString().Should().Be("192.168.1.9");
        devices.Cell(2, 6).GetDouble().Should().Be(2);
        devices.Cell(2, 7).GetString().Should().Be("135, 445");

        var findings = wb.Worksheet("Findings");
        findings.Cell(2, 1).GetString().Should().Be("Medium");
        findings.Cell(2, 2).GetString().Should().Be("192.168.1.9");
        findings.Cell(2, 5).GetString().Should().Be("SMB is exposed");

        wb.Worksheet("Summary").CellsUsed().Any(c => c.GetString().Contains("not endorsed or certified by the NVD")).Should().BeTrue();
    }

    [Fact]
    public void Formula_text_from_the_network_is_stored_as_text_never_as_a_formula()
    {
        using var wb = Open(Data(hostname: "=HYPERLINK(\"http://evil.example\",\"x\")", description: "@SUM(1+1)"));

        // Safe either way: a literal leading apostrophe, or Excel's own "quote prefix" flag
        // (ClosedXML may convert one into the other). What must never happen is a live formula.
        static void AssertInert(IXLCell cell, string dangerousStart)
        {
            cell.HasFormula.Should().BeFalse();
            var literal = cell.GetString().StartsWith("'" + dangerousStart);
            var quotePrefixed = cell.Style.IncludeQuotePrefix && cell.GetString().StartsWith(dangerousStart);
            (literal || quotePrefixed).Should().BeTrue($"cell text was '{cell.GetString()}'");
        }

        AssertInert(wb.Worksheet("Devices").Cell(2, 2), "=");
        AssertInert(wb.Worksheet("Findings").Cell(2, 5), "@");
    }
}

public class AdapterFilterTests
{
    [Theory]
    [InlineData("Ethernet 3-WFP Native MAC Layer LightWeight Filter-0000")]
    [InlineData("Ethernet 3-Npcap Packet Driver (NPCAP)-0000")]
    [InlineData("Ethernet 3-QoS Packet Scheduler-0000")]
    [InlineData("Ethernet 3-VirtualBox NDIS Light-Weight Filter-0000")]
    [InlineData("Ethernet 4-WFP Native MAC Layer LightWeight Filter-0000")]
    public void NDIS_filter_bindings_are_recognised(string name) =>
        AdapterFilter.IsFilterBinding(name).Should().BeTrue();

    [Theory]
    [InlineData("Ethernet")]
    [InlineData("Ethernet 3")]
    [InlineData("Wi-Fi")]
    [InlineData("OpenVPN Wintun")]
    [InlineData("OpenVPN TAP-Windows6")]
    [InlineData("Local Area Connection* 1")]
    [InlineData("Bluetooth Network Connection")]
    public void Real_adapters_are_kept(string name) =>
        AdapterFilter.IsFilterBinding(name).Should().BeFalse();

    [Fact]
    public void Meaningful_drops_bindings_and_lists_adapters_with_a_real_address_first()
    {
        var adapters = new List<AdapterInfo>
        {
            new("Ethernet 3", "Ethernet", null, "169.254.194.221", null, false),
            new("Ethernet 3-QoS Packet Scheduler-0000", "Ethernet", null, null, null, false),
            new("Wi-Fi", "Wireless80211", null, "192.168.100.10", null, true),
            new("Ethernet", "Ethernet", null, "10.0.0.100", null, true),
        };

        var result = AdapterFilter.Meaningful(adapters).Select(a => a.Name).ToList();

        result.Should().Equal("Ethernet", "Wi-Fi", "Ethernet 3");
    }
}

public class LocalAdapterLookupTests
{
    [Fact]
    public void A_six_byte_mac_is_formatted_with_colons()
    {
        LocalAdapterLookup.FormatMac(new byte[] { 0x48, 0xA4, 0x72, 0xB0, 0xDE, 0x71 }).Should().Be("48:A4:72:B0:DE:71");
    }

    [Fact]
    public void Empty_zero_or_odd_length_addresses_are_not_a_mac()
    {
        LocalAdapterLookup.FormatMac(null).Should().BeNull();
        LocalAdapterLookup.FormatMac(Array.Empty<byte>()).Should().BeNull();
        LocalAdapterLookup.FormatMac(new byte[6]).Should().BeNull();
        LocalAdapterLookup.FormatMac(new byte[] { 1, 2, 3 }).Should().BeNull();
    }
}
