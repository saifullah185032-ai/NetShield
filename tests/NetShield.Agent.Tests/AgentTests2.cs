using System.Net;
using FluentAssertions;
using NetShield.Agent;
using NetShield.Agent.Collectors;
using NetShield.Domain.Entities;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Agent.Tests;

public class TcpOwnerParsingTests
{
    private static byte[] V4Table(params (string Ip, int Port, int Pid)[] rows)
    {
        var bytes = new List<byte>(BitConverter.GetBytes(rows.Length));
        foreach (var (ip, port, pid) in rows)
        {
            bytes.AddRange(BitConverter.GetBytes(2));                                   // state: LISTEN
            bytes.AddRange(IPAddress.Parse(ip).GetAddressBytes());                      // local address
            bytes.AddRange(new byte[] { (byte)(port >> 8), (byte)(port & 0xFF), 0, 0 }); // local port: network byte order in the low 16 bits
            bytes.AddRange(new byte[8]);                                                // remote address + port
            bytes.AddRange(BitConverter.GetBytes(pid));
        }
        return bytes.ToArray();
    }

    private static byte[] V6Table(params (string Ip, int Port, int Pid)[] rows)
    {
        var bytes = new List<byte>(BitConverter.GetBytes(rows.Length));
        foreach (var (ip, port, pid) in rows)
        {
            bytes.AddRange(IPAddress.Parse(ip).GetAddressBytes());                      // local address (16)
            bytes.AddRange(new byte[4]);                                                // scope id
            bytes.AddRange(new byte[] { (byte)(port >> 8), (byte)(port & 0xFF), 0, 0 });
            bytes.AddRange(new byte[16 + 4 + 4]);                                       // remote address, scope id, port
            bytes.AddRange(BitConverter.GetBytes(2));                                   // state: LISTEN
            bytes.AddRange(BitConverter.GetBytes(pid));
        }
        return bytes.ToArray();
    }

    [Fact]
    public void An_ipv4_owner_table_is_decoded_into_address_port_and_process_id()
    {
        var rows = TcpOwners.ParseV4(V4Table(("0.0.0.0", 445, 4), ("127.0.0.1", 5432, 1234), ("192.168.1.5", 3389, 880)));

        rows.Should().HaveCount(3);
        rows[0].Address.Should().Be(IPAddress.Any);
        rows[0].Port.Should().Be(445);
        rows[0].ProcessId.Should().Be(4);
        rows[1].Address.Should().Be(IPAddress.Loopback);
        rows[1].Port.Should().Be(5432);
        rows[2].Port.Should().Be(3389);
        rows[2].ProcessId.Should().Be(880);
    }

    [Fact]
    public void An_ipv6_owner_table_is_decoded_too()
    {
        var rows = TcpOwners.ParseV6(V6Table(("::", 135, 900), ("::1", 8080, 77)));

        rows.Should().HaveCount(2);
        rows[0].Address.Should().Be(IPAddress.IPv6Any);
        rows[0].Port.Should().Be(135);
        rows[0].ProcessId.Should().Be(900);
        rows[1].Address.Should().Be(IPAddress.IPv6Loopback);
        rows[1].Port.Should().Be(8080);
    }

    [Fact]
    public void Truncated_or_empty_buffers_never_throw()
    {
        TcpOwners.ParseV4(ReadOnlySpan<byte>.Empty).Should().BeEmpty();
        TcpOwners.ParseV6(new byte[] { 1, 0 }).Should().BeEmpty();

        // claims 5 rows but carries bytes for one: only the complete row is returned
        var table = V4Table(("0.0.0.0", 80, 4));
        BitConverter.GetBytes(5).CopyTo(table, 0);
        TcpOwners.ParseV4(table).Should().ContainSingle();
    }

    [Fact]
    public void The_listening_program_is_named_in_the_exposure_finding()
    {
        var ports = new List<ListeningPort> { new("TCP", "0.0.0.0", 445, "all interfaces", 4, "System") };

        var finding = AgentAssessment.ExposureFindings(ports).Should().ContainSingle().Subject;

        finding.Evidence.Should().Contain("System").And.Contain("PID 4");
    }
}

public class SoftwareCpeTests
{
    [Theory]
    [InlineData("7-Zip 23.01 (x64 edition)", "23.01", "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*")]
    [InlineData("Google Chrome", "119.0.6045.160", "cpe:2.3:a:google:chrome:119.0.6045.160:*:*:*:*:*:*:*")]
    [InlineData("Notepad++ (64-bit x64)", "8.6.2", "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.2:*:*:*:*:*:*:*")]
    [InlineData("Python 3.12.1 (64-bit)", "3.12.1150.0", "cpe:2.3:a:python:python:3.12.1150.0:*:*:*:*:*:*:*")]
    [InlineData("Git", "2.43.0", "cpe:2.3:a:git-scm:git:2.43.0:*:*:*:*:*:*:*")]
    [InlineData("VLC media player", "3.0.20", "cpe:2.3:a:videolan:vlc_media_player:3.0.20:*:*:*:*:*:*:*")]
    [InlineData("Oracle VM VirtualBox 7.0.12", "7.0.12", "cpe:2.3:a:oracle:vm_virtualbox:7.0.12:*:*:*:*:*:*:*")]
    public void Recognised_programs_get_their_cpe_name(string name, string version, string expected) =>
        SoftwareCpe.TryBuild(new SoftwareItem(name, version, null)).Should().Be(expected);

    [Theory]
    [InlineData("GitHub Desktop", "3.3.5")]          // "Git" must not match a different product that merely starts with it
    [InlineData("Some Unknown Tool", "1.0")]
    [InlineData("7-Zip", null)]                       // no version: nothing exact to look up
    [InlineData("7-Zip", "")]
    [InlineData("7-Zip", "23.01 beta")]               // a version with a space is not a clean version
    [InlineData("7-Zip", "1.0;rm")]
    [InlineData("7-Zip", "$(evil)")]
    public void Anything_else_is_not_looked_up(string name, string? version) =>
        SoftwareCpe.TryBuild(new SoftwareItem(name, version, null)).Should().BeNull();

    [Fact]
    public void Recognise_keeps_only_programs_with_a_cpe()
    {
        var software = new[]
        {
            new SoftwareItem("7-Zip", "23.01", null),
            new SoftwareItem("Contoso Payroll", "4.2", "Contoso"),
            new SoftwareItem("Mozilla Firefox", "121.0", "Mozilla"),
        };

        AgentCve.Recognise(software).Select(r => r.Item.Name).Should().Equal("7-Zip", "Mozilla Firefox");
    }
}

public class AgentCveAndChecksTests
{
    private static readonly HostInfo Host = new("PC1", "Windows 11", "X64", false, "user");
    private static readonly DateTime Now = new(2026, 11, 20, 12, 0, 0, DateTimeKind.Utc);
    private const string UpdateKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install";
    private const string Rt = @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";

    private static CveMatch Match(string cve, Severity sev, string basis, bool kev = false) =>
        new("this machine", null, "7-Zip 23.01", cve, 7.8, sev, "A flaw in the archive parser.", true, basis, kev, 0.12);

    private static PostureCheck Check(FakeRegistry reg, string id) => PostureChecks.Evaluate(reg, Now).Single(c => c.Id == id);

    [Theory]
    [InlineData("2026-11-10 08:00:00", CheckStatus.Pass, Severity.Informational)]
    [InlineData("2026-09-20 08:00:00", CheckStatus.Fail, Severity.Medium)]    // 61 days
    [InlineData("2026-06-01 08:00:00", CheckStatus.Fail, Severity.High)]      // over 90 days
    public void Update_recency_is_judged_from_the_last_successful_installation(string last, CheckStatus status, Severity severity)
    {
        var c = Check(new FakeRegistry().Set(UpdateKey, "LastSuccessTime", last), "updates-recent");

        c.Status.Should().Be(status);
        c.Severity.Should().Be(severity);
        c.Evidence.Should().Contain("days ago");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not a date")]
    public void A_missing_or_unreadable_update_date_is_unknown_never_a_pass(string? value) =>
        Check(new FakeRegistry().Set(UpdateKey, "LastSuccessTime", value), "updates-recent").Status.Should().Be(CheckStatus.Unknown);

    [Fact]
    public void A_pending_restart_marker_is_found_in_either_location()
    {
        var viaUpdate = new FakeRegistry();
        viaUpdate.SubKeys[@"LocalMachine|Registry64|SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"] = new() { "RebootRequired" };
        Check(viaUpdate, "restart-pending").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.Low);

        var viaServicing = new FakeRegistry();
        viaServicing.SubKeys[@"LocalMachine|Registry64|SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"] = new() { "RebootPending" };
        Check(viaServicing, "restart-pending").Status.Should().Be(CheckStatus.Fail);

        Check(new FakeRegistry(), "restart-pending").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void Defender_realtime_protection_off_is_high_and_unrecorded_is_unknown()
    {
        Check(new FakeRegistry().Set(Rt, "DisableRealtimeMonitoring", 1), "defender-realtime").Should()
            .Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.High);
        Check(new FakeRegistry().Set(Rt, "DisableRealtimeMonitoring", 0), "defender-realtime").Status.Should().Be(CheckStatus.Pass);
        Check(new FakeRegistry(), "defender-realtime").Status.Should().Be(CheckStatus.Unknown);
    }

    [Fact]
    public void Cve_matches_become_findings_with_the_cve_id_kev_tag_and_their_basis()
    {
        var findings = AgentCve.ToFindings(new[]
        {
            Match("CVE-2099-0001", Severity.High, CveMatch.BasisCpe, kev: true),
            Match("CVE-2099-0002", Severity.Medium, CveMatch.BasisKeywordVersion),
        });

        findings.Should().HaveCount(2);
        findings[0].Title.Should().Contain("CVE-2099-0001").And.Contain("CISA KEV");
        findings[0].Source.Should().Be("Installed software");
        findings[0].Basis.Should().StartWith("NVD CPE match");
        findings[1].Basis.Should().StartWith("NVD keyword match");
        findings[0].Evidence.Should().Contain("CVSS 7.8");
    }

    [Fact]
    public void Merging_cve_findings_scores_cpe_matches_but_not_keyword_leads_and_states_the_coverage()
    {
        var baseResult = AgentAssessment.Assess(Host, new FakeRegistry(), () => new List<ListeningPort>(), "0.2.0", Now) with { Findings = new() };
        var run = new CveRun(
            AgentCve.ToFindings(new[]
            {
                Match("CVE-2099-0001", Severity.High, CveMatch.BasisCpe),
                Match("CVE-2099-0002", Severity.Medium, CveMatch.BasisKeywordVersion),
            }),
            Recognised: 2, Total: 5, Notes: new() { "1 of 2 service lookup(s) did not complete." });

        var merged = AgentAssessment.WithCve(baseResult, run);

        merged.Findings.Should().HaveCount(2);
        merged.Risk.Score.Should().Be(88, "only the exact-CPE High (-12) is scored; the keyword lead is listed, not counted");
        merged.NotChecked.Count(n => n.Contains("CVE matching")).Should().Be(1);
        merged.NotChecked.Should().Contain(n => n.Contains("2 of 5"));
        merged.NotChecked.Should().Contain("1 of 2 service lookup(s) did not complete.");
    }

    [Fact]
    public void The_cve_option_is_parsed_and_off_by_default()
    {
        AgentCli.Parse(new[] { "scan", "--cve" }).Options!.Cve.Should().BeTrue();
        AgentCli.Parse(new[] { "scan" }).Options!.Cve.Should().BeFalse();
    }
}
