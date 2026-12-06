using System.Net;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Win32;
using NetShield.Agent;
using NetShield.Agent.Collectors;
using NetShield.Domain.Entities;
using Xunit;

namespace NetShield.Agent.Tests;

/// <summary>A registry made of two dictionaries, so every check can be tested without a real machine.</summary>
internal sealed class FakeRegistry : IRegistryReader
{
    public Dictionary<string, object?> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<string>> SubKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

    public FakeRegistry Set(string key, string name, object? value)
    {
        Values[$"LocalMachine|{key}|{name}"] = value;
        return this;
    }

    public object? GetValue(RegistryHive hive, RegistryView view, string subKey, string valueName) =>
        Values.GetValueOrDefault($"{hive}|{subKey}|{valueName}");

    public IReadOnlyList<string> GetSubKeyNames(RegistryHive hive, RegistryView view, string subKey) =>
        SubKeys.GetValueOrDefault($"{hive}|{view}|{subKey}") ?? new List<string>();
}

public class PostureCheckTests
{
    private const string Fw = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
    private const string Smb = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    private const string Ts = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string Rdp = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    private const string Uac = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string Dns = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private const string Logon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string Def = @"SOFTWARE\Policies\Microsoft\Windows Defender";

    private static PostureCheck Check(FakeRegistry reg, string id) => PostureChecks.Evaluate(reg).Single(c => c.Id == id);

    [Fact]
    public void An_empty_registry_never_passes_what_it_cannot_read()
    {
        var checks = PostureChecks.Evaluate(new FakeRegistry());

        checks.Where(c => c.Id.StartsWith("firewall")).Should().OnlyContain(c => c.Status == CheckStatus.Unknown);
        Check(new FakeRegistry(), "smb1-server").Status.Should().Be(CheckStatus.Unknown);
        Check(new FakeRegistry(), "uac").Status.Should().Be(CheckStatus.Unknown);
    }

    [Theory]
    [InlineData("PublicProfile", "firewall-public", Severity.High)]
    [InlineData("DomainProfile", "firewall-domain", Severity.Medium)]
    [InlineData("StandardProfile", "firewall-private", Severity.Medium)]
    public void A_firewall_that_is_off_fails_with_the_profile_specific_severity(string profile, string id, Severity expected)
    {
        var reg = new FakeRegistry().Set(Fw + profile, "EnableFirewall", 0);

        var c = Check(reg, id);
        c.Status.Should().Be(CheckStatus.Fail);
        c.Severity.Should().Be(expected);
    }

    [Fact]
    public void A_firewall_that_is_on_passes()
    {
        Check(new FakeRegistry().Set(Fw + "PublicProfile", "EnableFirewall", 1), "firewall-public").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void Smb1_is_a_high_finding_only_when_it_is_explicitly_enabled()
    {
        Check(new FakeRegistry().Set(Smb, "SMB1", 1), "smb1-server").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.High);
        Check(new FakeRegistry().Set(Smb, "SMB1", 0), "smb1-server").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void Registry_numbers_may_arrive_as_text_or_long()
    {
        Check(new FakeRegistry().Set(Smb, "SMB1", "1"), "smb1-server").Status.Should().Be(CheckStatus.Fail);
        Check(new FakeRegistry().Set(Smb, "SMB1", 0L), "smb1-server").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void Remote_desktop_is_high_without_nla_low_with_it_and_a_pass_when_off()
    {
        var noNla = new FakeRegistry().Set(Ts, "fDenyTSConnections", 0).Set(Rdp, "UserAuthentication", 0);
        Check(noNla, "rdp").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.High);

        var withNla = new FakeRegistry().Set(Ts, "fDenyTSConnections", 0).Set(Rdp, "UserAuthentication", 1);
        Check(withNla, "rdp").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.Low);

        Check(new FakeRegistry().Set(Ts, "fDenyTSConnections", 1), "rdp").Status.Should().Be(CheckStatus.Pass);
        Check(new FakeRegistry(), "rdp").Status.Should().Be(CheckStatus.Unknown);
    }

    [Fact]
    public void Uac_off_is_high()
    {
        Check(new FakeRegistry().Set(Uac, "EnableLUA", 0), "uac").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.High);
        Check(new FakeRegistry().Set(Uac, "EnableLUA", 1), "uac").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void Llmnr_passes_only_when_a_policy_turns_it_off()
    {
        Check(new FakeRegistry().Set(Dns, "EnableMulticast", 0), "llmnr").Status.Should().Be(CheckStatus.Pass);
        Check(new FakeRegistry(), "llmnr").Should().Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.Low);
    }

    [Fact]
    public void Automatic_sign_in_is_detected_without_ever_reading_the_stored_password()
    {
        var reg = new FakeRegistry().Set(Logon, "AutoAdminLogon", "1").Set(Logon, "DefaultPassword", "SuperSecret!");

        var c = Check(reg, "autologon");

        c.Status.Should().Be(CheckStatus.Fail);
        (c.Evidence + c.Title + c.Remediation).Should().NotContain("SuperSecret");
        Check(new FakeRegistry().Set(Logon, "AutoAdminLogon", "0"), "autologon").Status.Should().Be(CheckStatus.Pass);
    }

    [Fact]
    public void A_policy_that_disables_defender_is_high()
    {
        Check(new FakeRegistry().Set(Def, "DisableAntiSpyware", 1), "defender-policy").Should()
            .Match<PostureCheck>(c => c.Status == CheckStatus.Fail && c.Severity == Severity.High);
        Check(new FakeRegistry(), "defender-policy").Status.Should().Be(CheckStatus.Pass);
    }
}

public class InventoryAndPortTests
{
    private const string Uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static void AddApp(FakeRegistry reg, string sub, string? name, string? version = null, string? publisher = null, object? systemComponent = null)
    {
        var key = Uninstall + "\\" + sub;
        reg.SubKeys.TryAdd($"LocalMachine|Registry64|{Uninstall}", new List<string>());
        reg.SubKeys[$"LocalMachine|Registry64|{Uninstall}"].Add(sub);
        reg.Set(key, "DisplayName", name).Set(key, "DisplayVersion", version).Set(key, "Publisher", publisher).Set(key, "SystemComponent", systemComponent);
    }

    [Fact]
    public void Inventory_lists_named_programs_sorted_skips_hidden_components_and_collapses_duplicates()
    {
        var reg = new FakeRegistry();
        AddApp(reg, "a", "Zip Tool", "1.2", "Acme");
        AddApp(reg, "b", "7-Zip", "23.01");
        AddApp(reg, "c", "Hidden Runtime", "9", systemComponent: 1);
        AddApp(reg, "d", null);
        AddApp(reg, "e", "Zip Tool", "1.2", "Acme");      // same program listed twice
        AddApp(reg, "f", "Zip Tool", "2.0", "Acme");      // different version: kept

        var items = SoftwareInventory.Collect(reg);

        items.Select(i => $"{i.Name} {i.Version}").Should().Equal("7-Zip 23.01", "Zip Tool 1.2", "Zip Tool 2.0");
    }

    [Fact]
    public void Listening_scope_distinguishes_loopback_from_everything_else()
    {
        ListeningPorts.Scope(IPAddress.Loopback).Should().Be("loopback only");
        ListeningPorts.Scope(IPAddress.IPv6Loopback).Should().Be("loopback only");
        ListeningPorts.Scope(IPAddress.Any).Should().Be("all interfaces");
        ListeningPorts.Scope(IPAddress.IPv6Any).Should().Be("all interfaces");
        ListeningPorts.Scope(IPAddress.Parse("192.168.1.5")).Should().Be("specific address");
    }

    [Fact]
    public void Only_ports_reachable_beyond_the_machine_become_findings()
    {
        var ports = new List<ListeningPort>
        {
            new("TCP", "127.0.0.1", 23, "loopback only"),       // Telnet on loopback: not reachable, no finding
            new("TCP", "0.0.0.0", 445, "all interfaces"),       // SMB for everyone: Medium
            new("UDP", "0.0.0.0", 137, "all interfaces"),       // UDP is not assessed by the port rules
        };

        var findings = AgentAssessment.ExposureFindings(ports);

        findings.Should().ContainSingle().Which.Title.Should().Contain("445");
        findings.Single().Severity.Should().Be(Severity.Medium);
        findings.Single().Source.Should().Be("Listening port");
    }
}

public class AssessmentTests
{
    private static readonly HostInfo Host = new("PC1", "Windows 11", "X64", false, "user");

    private static AssessmentResult Assess(FakeRegistry reg, List<ListeningPort>? ports = null) =>
        AgentAssessment.Assess(Host, reg, () => ports ?? new List<ListeningPort>(), "0.1.0", DateTime.UtcNow);

    [Fact]
    public void Failed_checks_and_exposed_ports_become_findings_and_lower_the_score()
    {
        var reg = new FakeRegistry()
            .Set(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 1)            // High  -12
            .Set(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1);
        var ports = new List<ListeningPort> { new("TCP", "0.0.0.0", 23, "all interfaces") };          // Critical -25

        var result = Assess(reg, ports);

        result.Findings.Should().Contain(f => f.Severity == Severity.Critical && f.Title.Contains("23"));
        result.Findings.Should().Contain(f => f.Title.Contains("SMBv1"));
        result.Findings.Select(f => f.Severity).Should().BeInDescendingOrder();
        result.Risk.Score.Should().BeLessThan(100);
        result.SchemaVersion.Should().Be(AgentAssessment.SchemaVersion);
    }

    [Fact]
    public void A_clean_but_incomplete_result_always_says_what_was_not_checked()
    {
        var result = Assess(new FakeRegistry());

        result.NotChecked.Should().Contain(n => n.Contains("CVE matching"));
        result.NotChecked.Should().Contain(n => n.Contains("traffic", StringComparison.OrdinalIgnoreCase));
        // unreadable settings are listed too, not treated as passes
        result.NotChecked.Should().Contain(n => n.Contains("firewall", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(Severity.Medium, Severity.Low, 1)]
    [InlineData(Severity.Medium, Severity.Medium, 1)]
    [InlineData(Severity.Medium, Severity.High, 0)]
    public void The_exit_code_reflects_the_threshold(Severity found, Severity threshold, int expected)
    {
        var result = Assess(new FakeRegistry()) with
        {
            Findings = new() { new AgentFinding("Configuration", found, "x", "y", "z") },
        };

        AgentAssessment.ExitCode(result, threshold).Should().Be(expected);
        AgentAssessment.ExitCode(result, null).Should().Be(0);
    }
}

public class ReportAndCliTests
{
    private static AssessmentResult Result(string softwareName) => new(
        1, "0.1.0", DateTime.UtcNow, DateTime.UtcNow, new HostInfo("PC<1>", "Windows", "X64", true, "me"),
        new() { new SoftwareItem(softwareName, "1.0", "Pub & Co") },
        new() { new ListeningPort("TCP", "0.0.0.0", 445, "all interfaces") },
        new() { new PostureCheck("uac", "UAC is on", CheckStatus.Pass, Severity.Informational, "EnableLUA = 1", "n/a") },
        new() { new AgentFinding("Configuration", Severity.High, "<img src=x onerror=alert(1)>", "e", "r") },
        new AgentRisk(88, "B", "explanation"), new() { "Traffic monitoring is not available yet." });

    [Fact]
    public void Text_that_came_from_the_machine_is_html_encoded_in_the_report()
    {
        var html = AgentReport.ToHtml(Result("<script>alert('x')</script>"));

        html.Should().NotContain("<script>alert").And.NotContain("<img src=x");
        html.Should().Contain("&lt;script&gt;").And.Contain("&amp; Co").And.Contain("What was not checked");
        html.Should().NotContain("<script");   // the report itself never contains script
    }

    [Fact]
    public void The_json_result_has_a_schema_version_and_readable_enums()
    {
        using var doc = JsonDocument.Parse(AgentReport.ToJson(Result("App")));

        doc.RootElement.GetProperty("SchemaVersion").GetInt32().Should().Be(1);
        doc.RootElement.GetProperty("Findings")[0].GetProperty("Severity").GetString().Should().Be("High");
        doc.RootElement.GetProperty("PostureChecks")[0].GetProperty("Status").GetString().Should().Be("Pass");
    }

    [Fact]
    public void Arguments_are_parsed_with_sensible_defaults()
    {
        var (defaults, _) = AgentCli.Parse(Array.Empty<string>());
        defaults!.Command.Should().Be("scan");
        defaults.Formats.Should().BeEquivalentTo(new[] { "json", "html" });
        defaults.Threshold.Should().BeNull();

        var (full, error) = AgentCli.Parse(new[] { "scan", "--output-dir", "C:\\out", "--format", "json", "--severity-threshold", "High", "--quiet" });
        error.Should().BeNull();
        full!.OutputDir.Should().Be("C:\\out");
        full.Formats.Should().BeEquivalentTo(new[] { "json" });
        full.Threshold.Should().Be(Severity.High);
        full.Quiet.Should().BeTrue();
    }

    [Theory]
    [InlineData("frobnicate")]
    [InlineData("scan", "--nope")]
    [InlineData("scan", "--format", "pdf")]
    [InlineData("scan", "--severity-threshold", "informational")]
    [InlineData("scan", "--severity-threshold", "extreme")]
    [InlineData("scan", "--output-dir")]
    public void Bad_arguments_are_rejected_with_a_message(params string[] args)
    {
        var (options, error) = AgentCli.Parse(args);

        options.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void A_usage_error_exits_with_code_2_and_prints_the_usage()
    {
        var output = new StringWriter();
        var error = new StringWriter();

        AgentCli.Run(new[] { "frobnicate" }, output, error).Should().Be(2);
        error.ToString().Should().Contain("Unknown command").And.Contain("netshield-agent <command>");
    }

    [Fact]
    public void Version_prints_the_tool_version_and_exits_0()
    {
        var output = new StringWriter();

        AgentCli.Run(new[] { "version" }, output, new StringWriter()).Should().Be(0);
        output.ToString().Should().StartWith("netshield-agent ");
    }
}
