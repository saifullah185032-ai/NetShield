using FluentAssertions;
using NetShield.Agent;
using NetShield.Agent.Collectors;
using NetShield.Domain.Entities;
using Xunit;

namespace NetShield.Agent.Tests;

public class FindingWordingTests
{
    private const string Fw = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
    private const string FwPolicy = @"SOFTWARE\Policies\Microsoft\WindowsFirewall\";

    private static PostureCheck Check(FakeRegistry reg, string id) => PostureChecks.Evaluate(reg).Single(c => c.Id == id);

    [Fact]
    public void A_failed_firewall_check_becomes_a_finding_that_says_the_firewall_is_OFF_not_on()
    {
        var reg = new FakeRegistry().Set(Fw + "PublicProfile", "EnableFirewall", 0);

        var finding = AgentAssessment.ConfigurationFindings(PostureChecks.Evaluate(reg)).Single(f => f.Title.Contains("public"));

        finding.Title.Should().Be("Windows Firewall is OFF for the public network profile");
        finding.Severity.Should().Be(Severity.High);
        finding.Title.Should().NotContain("is on");
    }

    [Fact]
    public void Every_failing_check_has_a_problem_wording_that_differs_from_its_healthy_title()
    {
        // Worst-case machine: everything that can fail, fails.
        var reg = new FakeRegistry()
            .Set(Fw + "DomainProfile", "EnableFirewall", 0)
            .Set(Fw + "StandardProfile", "EnableFirewall", 0)
            .Set(Fw + "PublicProfile", "EnableFirewall", 0)
            .Set(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 1)
            .Set(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 0)
            .Set(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", 0)
            .Set(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 0)
            .Set(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon", "1")
            .Set(@"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", 1)
            .Set(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", 1)
            .Set(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install", "LastSuccessTime", "2020-01-01 00:00:00");
        reg.SubKeys[@"LocalMachine|Registry64|SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"] = new List<string> { "RebootRequired" };

        var failed = PostureChecks.Evaluate(reg).Where(c => c.Status == CheckStatus.Fail).ToList();

        failed.Should().HaveCountGreaterThan(8);
        failed.Should().OnlyContain(c => c.Problem != null && c.Problem != c.Title);
        AgentAssessment.ConfigurationFindings(failed).Select(f => f.Title).Should().OnlyHaveUniqueItems();
    }

    [Fact]
    public void The_LLMNR_finding_describes_the_gap_not_the_desired_state()
    {
        var finding = AgentAssessment.ConfigurationFindings(PostureChecks.Evaluate(new FakeRegistry())).Single(f => f.Title.Contains("LLMNR"));

        finding.Title.Should().Contain("not disabled");
    }

    [Fact]
    public void A_firewall_policy_overrides_the_local_setting()
    {
        // The local setting says on, but Group Policy turns it off: the effective state is off, and the evidence says it came from policy.
        var reg = new FakeRegistry()
            .Set(Fw + "PublicProfile", "EnableFirewall", 1)
            .Set(FwPolicy + "PublicProfile", "EnableFirewall", 0);

        var c = Check(reg, "firewall-public");

        c.Status.Should().Be(CheckStatus.Fail);
        c.Evidence.Should().Contain("policy");
    }

    [Fact]
    public void A_firewall_policy_that_turns_it_on_wins_over_a_local_off()
    {
        var reg = new FakeRegistry()
            .Set(Fw + "PublicProfile", "EnableFirewall", 0)
            .Set(FwPolicy + "PublicProfile", "EnableFirewall", 1);

        Check(reg, "firewall-public").Status.Should().Be(CheckStatus.Pass);
    }
}

public class AgentConsoleTests
{
    private static AssessmentResult Result(params AgentFinding[] findings) => new(
        1, "0.11.0", DateTime.UtcNow, DateTime.UtcNow, new HostInfo("PC1", "Windows", "X64", true, "admin"),
        new List<SoftwareItem> { new("App", "1.0", "Pub") }, new List<ListeningPort>(),
        new List<PostureCheck> { new("uac", "UAC is on", CheckStatus.Pass, Severity.Informational, "EnableLUA = 1", "n/a") },
        findings.ToList(), new AgentRisk(61, "C", "x"), new List<string> { "not checked" });

    [Fact]
    public void The_summary_lists_every_finding_with_its_evidence_and_the_first_fix()
    {
        var writer = new StringWriter();
        var ui = new AgentConsole(writer, quiet: false);

        ui.Summary(Result(
            new AgentFinding("Configuration", Severity.High, "Windows Firewall is OFF for the public network profile", "EnableFirewall = 0", "Turn it on"),
            new AgentFinding("Configuration", Severity.Low, "LLMNR name resolution is not disabled", "No policy", "Disable it")),
            new[] { @".\out\report.html" }, elevated: true);

        var text = writer.ToString();
        text.Should().Contain("61/100 (grade C)").And.Contain("2 finding(s)").And.Contain("1 high, 1 low");
        text.Should().Contain("HIGH").And.Contain("Windows Firewall is OFF").And.Contain("EnableFirewall = 0");
        text.Should().Contain("Fix first").And.Contain("Turn it on");
        text.Should().Contain("report.html").And.Contain("1 item(s)");
        text.Should().NotContain("as Administrator");
    }

    [Fact]
    public void Quiet_mode_prints_nothing_and_a_standard_user_is_told_about_it()
    {
        var quiet = new StringWriter();
        var ui = new AgentConsole(quiet, quiet: true);
        ui.Banner("0.11.0", new HostInfo("PC1", "Windows", "X64", false, "u"));
        ui.Step("x");
        ui.Summary(Result(), Array.Empty<string>(), elevated: false);
        quiet.ToString().Should().BeEmpty();

        var loud = new StringWriter();
        new AgentConsole(loud, quiet: false).Summary(Result(), Array.Empty<string>(), elevated: false);
        loud.ToString().Should().Contain("as Administrator");
    }

    [Fact]
    public void Steps_are_timestamped_and_long_text_is_clipped()
    {
        var writer = new StringWriter();
        new AgentConsole(writer, quiet: false).Step("Reading installed software");

        writer.ToString().Should().MatchRegex(@"\[\d\d:\d\d\] > Reading installed software");
        AgentConsole.Clip(new string('x', 200), 20).Should().HaveLength(20).And.EndWith("...");
    }

    [Fact]
    public void Assess_reports_each_real_step_in_order()
    {
        var steps = new List<string>();
        var host = new HostInfo("PC1", "Windows", "X64", false, "u");

        AgentAssessment.Assess(host, new FakeRegistry(), () => new List<ListeningPort>(), "0.11.0", DateTime.UtcNow, null, steps.Add);

        steps.Should().HaveCount(4);
        steps[0].Should().Contain("software");
        steps[1].Should().Contain("ports");
        steps[2].Should().Contain("configuration");
        steps[3].Should().Contain("score");
    }
}

public class SmbDriverTests
{
    [Fact]
    public void A_disabled_SMBv1_driver_counts_as_a_pass_when_the_server_value_is_not_set()
    {
        var reg = new FakeRegistry().Set(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", 4);

        var check = PostureChecks.Evaluate(reg).Single(c => c.Id == "smb1-server");

        check.Status.Should().Be(CheckStatus.Pass);
        check.Evidence.Should().Contain("mrxsmb10");
    }

    [Fact]
    public void An_enabled_SMBv1_driver_without_a_server_value_stays_unknown_never_guessed()
    {
        var reg = new FakeRegistry().Set(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", 3);

        PostureChecks.Evaluate(reg).Single(c => c.Id == "smb1-server").Status.Should().Be(CheckStatus.Unknown);
    }

    [Fact]
    public void An_explicit_server_value_still_wins_over_the_driver()
    {
        var reg = new FakeRegistry()
            .Set(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 1)
            .Set(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", 4);

        PostureChecks.Evaluate(reg).Single(c => c.Id == "smb1-server").Status.Should().Be(CheckStatus.Fail);
    }
}

public class BrandingTests
{
    [Fact]
    public void The_embedded_logo_is_a_real_png_data_uri()
    {
        BrandLogo.DataUri.Should().StartWith("data:image/png;base64,");
        var bytes = Convert.FromBase64String(BrandLogo.DataUri["data:image/png;base64,".Length..]);
        bytes.Take(8).Should().Equal(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A);
    }

    [Fact]
    public void The_agent_report_carries_the_logo()
    {
        var result = new AssessmentResult(
            1, "1.0.1", DateTime.UtcNow, DateTime.UtcNow, new HostInfo("PC1", "Windows", "X64", true, "admin"),
            new List<SoftwareItem>(), new List<ListeningPort>(), new List<PostureCheck>(), new List<AgentFinding>(),
            new AgentRisk(100, "A", "x"), new List<string>());

        AgentReport.ToHtml(result).Should().Contain(BrandLogo.DataUri);
    }
}
