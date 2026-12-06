using FluentAssertions;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class AnalyzerConfirmationTests
{
    private static DiscoveredDeviceDto Device(int port, string service, Dictionary<int, bool>? confirmed = null) =>
        new("192.168.1.1", null, null, null, new List<int> { port }, new Dictionary<int, string> { [port] = service }, null, confirmed);

    private static readonly VulnerabilityAnalyzer Analyzer = new();

    [Fact]
    public void A_tcpwrapped_port_is_an_observation_not_a_service_specific_finding()
    {
        // Regression: a phone hotspot answered on port 21 and was reported as "FTP is open" (Medium).
        var findings = Analyzer.Analyze(new[] { Device(21, "tcpwrapped") });

        var f = findings.Should().ContainSingle().Subject;
        f.Severity.Should().Be(Severity.Informational);
        f.Description.Should().Contain("tcpwrapped").And.NotContain("FTP is open");
        f.ConfidenceLevel.Should().StartWith(FindingStore.HeuristicPrefix);   // so FindingStore keeps managing it
    }

    [Fact]
    public void A_service_that_nmap_only_guessed_from_the_port_number_says_so()
    {
        var findings = Analyzer.Analyze(new[] { Device(21, "ftp", new() { [21] = false }) });

        var f = findings.Should().ContainSingle().Subject;
        f.Severity.Should().Be(Severity.Medium);
        f.ConfidenceLevel.Should().Contain("port number only").And.StartWith(FindingStore.HeuristicPrefix);
    }

    [Fact]
    public void A_probed_service_or_unknown_confirmation_keeps_the_standard_wording()
    {
        Analyzer.Analyze(new[] { Device(21, "ftp vsftpd 3.0.3", new() { [21] = true }) }).Single().ConfidenceLevel
            .Should().Contain("based on the port being open");
        Analyzer.Analyze(new[] { Device(21, "ftp") }).Single().ConfidenceLevel.Should().Contain("based on the port being open");
    }

    [Theory]
    [InlineData(16992)]
    [InlineData(16993)]
    [InlineData(623)]
    public void Out_of_band_management_ports_are_flagged(int port)
    {
        var f = Analyzer.Analyze(new[] { Device(port, "") }).Should().ContainSingle().Subject;

        f.Severity.Should().Be(Severity.Medium);
        f.Remediation.Should().Contain("firmware");
    }

    [Fact]
    public void Informational_findings_do_not_change_the_score()
    {
        var entities = Analyzer.ToEntities(Analyzer.Analyze(new[] { Device(21, "tcpwrapped") }),
            new Dictionary<string, Guid> { ["192.168.1.1"] = Guid.NewGuid() });

        RiskScoringService.Calculate(entities).Score.Should().Be(100);
    }

    [Fact]
    public void The_service_confirmation_survives_the_round_trip_through_stored_json()
    {
        var device = Device(80, "http", new() { [80] = false });
        var json = System.Text.Json.JsonSerializer.Serialize(device);

        DeviceRawJson.Read(json)!.ServiceConfirmed.Should().Equal(new Dictionary<int, bool> { [80] = false });
        DeviceRawJson.Read("not json").Should().BeNull();
        DeviceRawJson.Read(null).Should().BeNull();
    }
}

public class OuiAndLogoTests
{
    [Fact]
    public void The_nmap_prefix_table_is_parsed_and_looked_up_by_any_mac_notation()
    {
        var table = OuiLookup.Parse(new[]
        {
            "# comment", "", "48A472 Intel Corporate", "5CB26D\tIntel Corporate", "000000 Xerox", "bad line", "12345 short",
        });

        OuiLookup.Lookup(table, "48:A4:72:B0:DE:70").Should().Be("Intel Corporate");
        OuiLookup.Lookup(table, "48-a4-72-b0-de-70").Should().Be("Intel Corporate");
        OuiLookup.Lookup(table, "5c:b2:6d:78:6b:08").Should().Be("Intel Corporate");
        OuiLookup.Lookup(table, "AA:BB:CC:00:00:01").Should().BeNull();
        OuiLookup.Lookup(table, null).Should().BeNull();
        OuiLookup.Lookup(table, "48:A4").Should().BeNull();
    }

    [Fact]
    public void Logo_type_is_decided_by_the_file_signature_not_the_name()
    {
        ReportLogo.DetectMime(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }).Should().Be("image/png");
        ReportLogo.DetectMime(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }).Should().Be("image/jpeg");
        ReportLogo.DetectMime("GIF89a"u8.ToArray()).Should().Be("image/gif");
        ReportLogo.DetectMime("<svg onload=alert(1)>"u8.ToArray()).Should().BeNull();
        ReportLogo.DetectMime(Array.Empty<byte>()).Should().BeNull();
    }

    [Fact]
    public void A_valid_logo_becomes_a_data_uri_and_bad_ones_give_a_reason()
    {
        var dir = Path.Combine(Path.GetTempPath(), "netshield-logo-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var png = Path.Combine(dir, "logo.png");
            File.WriteAllBytes(png, new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3 });
            ReportLogo.TryLoadDataUri(png, out var ok).Should().StartWith("data:image/png;base64,");
            ok.Should().BeNull();

            var svg = Path.Combine(dir, "logo.png"); // even with a .png name, the content decides
            File.WriteAllText(Path.Combine(dir, "evil.png"), "<svg onload='x'/>");
            ReportLogo.TryLoadDataUri(Path.Combine(dir, "evil.png"), out var notImage).Should().BeNull();
            notImage.Should().Contain("PNG, JPEG or GIF");

            var big = Path.Combine(dir, "big.png");
            File.WriteAllBytes(big, new byte[ReportLogo.MaxBytes + 1]);
            ReportLogo.TryLoadDataUri(big, out var tooBig).Should().BeNull();
            tooBig.Should().Contain("KB");

            ReportLogo.TryLoadDataUri(Path.Combine(dir, "missing.png"), out var missing).Should().BeNull();
            missing.Should().Contain("not found");
            ReportLogo.TryLoadDataUri("", out var none).Should().BeNull();
            none.Should().BeNull();
            svg.Should().NotBeNull();
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData("Heuristic — based on the port being open; does not confirm", "Heuristic")]
    [InlineData("NVD CPE match (exact version, via NVD's cpeName search)", "NVD CPE match")]
    [InlineData("NVD keyword match (service-name-only search — no version)", "NVD keyword match")]
    [InlineData("Manual", "Manual")]
    [InlineData("", "—")]
    [InlineData(null, "—")]
    public void The_report_basis_column_uses_the_short_label(string? confidence, string expected) =>
        ReportText.ShortBasis(confidence).Should().Be(expected);
}
