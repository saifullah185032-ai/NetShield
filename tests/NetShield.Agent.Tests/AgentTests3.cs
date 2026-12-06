using FluentAssertions;
using NetShield.Agent;
using NetShield.Domain.Entities;
using Xunit;

namespace NetShield.Agent.Tests;

public class AgentCompareTests
{
    private static AssessmentResult Result(int score, AgentFinding[] findings, SoftwareItem[]? software = null, ListeningPort[]? ports = null) => new(
        1, "0.2.0", DateTime.UtcNow, DateTime.UtcNow, new HostInfo("PC1", "Windows", "X64", false, "u"),
        (software ?? Array.Empty<SoftwareItem>()).ToList(), (ports ?? Array.Empty<ListeningPort>()).ToList(), new(), findings.ToList(),
        new AgentRisk(score, "B", "x"), new());

    private static AgentFinding Finding(Severity s, string title) => new("Configuration", s, title, "e", "r");

    [Fact]
    public void New_and_resolved_findings_ports_and_software_are_reported_with_the_score_change()
    {
        var before = Result(70,
            new[] { Finding(Severity.High, "SMBv1 is on"), Finding(Severity.Low, "LLMNR is on") },
            new[] { new SoftwareItem("7-Zip", "22.01", null), new SoftwareItem("Old Tool", "1.0", null) },
            new[] { new ListeningPort("TCP", "0.0.0.0", 23, "all interfaces") });
        var after = Result(95,
            new[] { Finding(Severity.Low, "LLMNR is on"), Finding(Severity.Medium, "RDP is on") },
            new[] { new SoftwareItem("7-Zip", "23.01", null) },
            new[] { new ListeningPort("TCP", "0.0.0.0", 3389, "all interfaces") });

        var c = AgentCompare.Compare(before, after);

        c.NewFindings.Select(f => f.Title).Should().Equal("RDP is on");
        c.ResolvedFindings.Select(f => f.Title).Should().Equal("SMBv1 is on");
        c.SoftwareAdded.Should().Equal("7-Zip 23.01");
        c.SoftwareRemoved.Should().Equal("7-Zip 22.01", "Old Tool 1.0");
        c.PortsOpened.Should().Equal("TCP 3389 (all interfaces)");
        c.PortsClosed.Should().Equal("TCP 23 (all interfaces)");
        (c.ScoreBefore, c.ScoreAfter).Should().Be((70, 95));
        AgentCompare.ToText(c, before, after).Should().Contain("improved: 70 -> 95").And.Contain("+ [Medium] RDP is on");
    }

    [Fact]
    public void Identical_results_have_no_differences()
    {
        var r = Result(90, new[] { Finding(Severity.Low, "x") });

        var c = AgentCompare.Compare(r, r);

        c.NewFindings.Should().BeEmpty();
        c.ResolvedFindings.Should().BeEmpty();
        AgentCompare.ToText(c, r, r).Should().Contain("unchanged");
    }

    [Fact]
    public void The_compare_command_reads_real_result_files_and_sets_the_exit_code_from_new_findings()
    {
        var dir = Path.Combine(Path.GetTempPath(), "agent-compare-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var beforePath = Path.Combine(dir, "before.json");
            var afterPath = Path.Combine(dir, "after.json");
            File.WriteAllText(beforePath, AgentReport.ToJson(Result(100, Array.Empty<AgentFinding>())));
            File.WriteAllText(afterPath, AgentReport.ToJson(Result(88, new[] { Finding(Severity.High, "New problem") })));

            var output = new StringWriter();
            AgentCli.Run(new[] { "compare", beforePath, afterPath }, output, new StringWriter()).Should().Be(0);
            output.ToString().Should().Contain("worsened: 100 -> 88").And.Contain("New problem");

            AgentCli.Run(new[] { "compare", beforePath, afterPath, "--severity-threshold", "high" }, new StringWriter(), new StringWriter()).Should().Be(1);
            AgentCli.Run(new[] { "compare", beforePath, afterPath, "--severity-threshold", "critical" }, new StringWriter(), new StringWriter()).Should().Be(0);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Bad_files_and_missing_arguments_are_refused_with_exit_code_2()
    {
        var error = new StringWriter();
        AgentCli.Run(new[] { "compare", "only-one.json" }, new StringWriter(), error).Should().Be(2);
        error.ToString().Should().Contain("exactly two files");

        var missing = new StringWriter();
        AgentCli.Run(new[] { "compare", "no-such-before.json", "no-such-after.json" }, new StringWriter(), missing).Should().Be(2);
        missing.ToString().Should().Contain("Could not compare");

        var dir = Path.Combine(Path.GetTempPath(), "agent-compare-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var bad = Path.Combine(dir, "bad.json");
            File.WriteAllText(bad, "{ this is not json");
            AgentCli.Run(new[] { "compare", bad, bad }, new StringWriter(), new StringWriter()).Should().Be(2);

            var future = Path.Combine(dir, "future.json");
            File.WriteAllText(future, AgentReport.ToJson(Result(90, Array.Empty<AgentFinding>())).Replace("\"SchemaVersion\": 1", "\"SchemaVersion\": 99"));
            var wrongVersion = new StringWriter();
            AgentCli.Run(new[] { "compare", future, future }, new StringWriter(), wrongVersion).Should().Be(2);
            wrongVersion.ToString().Should().Contain("format 99");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Compare_accepts_two_paths_and_other_commands_still_reject_stray_arguments()
    {
        var (options, error) = AgentCli.Parse(new[] { "compare", "a.json", "b.json" });
        error.Should().BeNull();
        options!.Paths.Should().Equal("a.json", "b.json");

        AgentCli.Parse(new[] { "scan", "stray.json" }).Options.Should().BeNull();
    }
}
