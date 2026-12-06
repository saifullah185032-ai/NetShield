using FluentAssertions;
using NetShield.Application;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.Vulnerability;
using Xunit;

namespace NetShield.Tests;

public class ActivityMathTests
{
    [Fact]
    public void A_known_duration_wins_then_the_median_of_past_runs_then_nothing()
    {
        ActivityMath.Estimate(new[] { 10.0, 20.0 }, TimeSpan.FromSeconds(23)).Should().Be(TimeSpan.FromSeconds(23));
        ActivityMath.Estimate(new[] { 30.0, 10.0, 20.0 }, null).Should().Be(TimeSpan.FromSeconds(20));
        ActivityMath.Estimate(new[] { 10.0, 20.0, 30.0, 40.0 }, null).Should().Be(TimeSpan.FromSeconds(25));
        ActivityMath.Estimate(Array.Empty<double>(), null).Should().BeNull();
        ActivityMath.Estimate(null, null).Should().BeNull();
    }

    [Fact]
    public void History_keeps_only_the_newest_five_runs_and_ignores_trivially_short_ones()
    {
        var history = new List<double>();
        for (var i = 1; i <= 8; i++) history = ActivityMath.AddToHistory(history, 10 * i);

        history.Should().Equal(40, 50, 60, 70, 80);
        ActivityMath.AddToHistory(history, 0.4).Should().Equal(history);
    }

    [Fact]
    public void Progress_is_capped_at_95_percent_and_disappears_when_a_run_takes_clearly_too_long()
    {
        var estimate = TimeSpan.FromSeconds(60);

        ActivityMath.Fraction(TimeSpan.FromSeconds(30), estimate).Should().BeApproximately(0.5, 1e-9);
        ActivityMath.Fraction(TimeSpan.FromSeconds(62), estimate).Should().Be(0.95);
        ActivityMath.Fraction(TimeSpan.FromSeconds(90), estimate).Should().BeNull("no pretending at 95% once it is well over the usual time");
        ActivityMath.Fraction(TimeSpan.FromSeconds(5), null).Should().BeNull();
    }

    [Fact]
    public void The_timing_text_states_elapsed_usual_time_and_overruns()
    {
        ActivityMath.Timing(TimeSpan.FromSeconds(23), TimeSpan.FromSeconds(70)).Should().Be("0:23 elapsed · usually about 1:10");
        ActivityMath.Timing(TimeSpan.FromSeconds(23), null).Should().Be("0:23 elapsed");
        ActivityMath.Timing(TimeSpan.FromSeconds(100), TimeSpan.FromSeconds(60)).Should().Contain("taking longer than usual");
        ActivityMath.FormatDuration(TimeSpan.FromSeconds(3725)).Should().Be("1:02:05");
    }

    [Fact]
    public void Tips_wrap_around_and_are_never_empty()
    {
        ActivityTips.All.Should().OnlyContain(t => t.Length > 10);
        ActivityTips.At(ActivityTips.All.Length).Should().Be(ActivityTips.At(0));
        ActivityTips.At(-1).Should().Be(ActivityTips.All[^1]);
    }

    [Fact]
    public void The_null_tracker_is_a_harmless_stand_in()
    {
        using var handle = NullActivityTracker.Instance.Begin("x", "y", "z", "k", TimeSpan.FromSeconds(3));

        var act = () => handle.Report("detail", 0.5);
        act.Should().NotThrow();
    }
}

public class ReportAndComparisonFixTests
{
    [Fact]
    public void A_scan_choice_prints_as_its_label_not_as_a_record_dump()
    {
        var choice = new ScanChoice(Guid.NewGuid(), Guid.NewGuid(), "192.168.100.0/24", new DateTime(2026, 11, 21, 13, 0, 0, DateTimeKind.Utc), 6);

        choice.ToString().Should().Be(choice.Label).And.Contain("192.168.100.0/24").And.Contain("6 device(s)").And.NotContain("ScanId");
    }

    [Fact]
    public void Epss_is_shown_as_46_6_percent_with_no_stray_space()
    {
        var match = new CveMatch("this machine", null, "7-Zip", "CVE-1", 5.0, Severity.Medium, "d", true, CveMatch.BasisCpe, false, 0.4660);

        match.Tags.Should().Be(" [EPSS 46.6%]");
    }
}

public class ObsoleteKeywordFindingTests
{
    private static VulnerabilityEntity Cve(Guid device, string service, string confidence, FindingStatus status = FindingStatus.Open) => new()
    {
        DeviceId = device, CveId = "CVE-2002-0597", Severity = Severity.Medium, Status = status,
        Description = $"[{service}] [EPSS 46.6%] LANMAN service on Microsoft Windows 2000 ...", ConfidenceLevel = confidence,
    };

    [Fact]
    public async Task Old_keyword_matches_on_bare_protocol_names_are_retired_and_everything_else_is_left_alone()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();
        t.Db.Vulnerabilities.AddRange(
            Cve(device, "microsoft-ds", "NVD keyword match (service-name-only search ...)"),                    // retire
            Cve(device, "msrpc", "NVD keyword match (service-name-only search ...)"),                          // retire
            Cve(device, "OpenSSH 7.4", "NVD keyword match (product+version search)"),                           // a real product: keep
            Cve(device, "microsoft-ds", "NVD CPE match (exact version, via NVD's cpeName search)"),             // not a keyword match: keep
            Cve(device, "microsoft-ds", "NVD keyword match (service-name-only search ...)", FindingStatus.Fixed), // already closed: keep as is
            new VulnerabilityEntity { DeviceId = device, Severity = Severity.Low, Description = "[microsoft-ds] x", ConfidenceLevel = "Heuristic — port" });
        await t.Db.SaveChangesAsync();

        var retired = await FindingStore.RetireObsoleteKeywordFindingsAsync(t.Db, new DateTime(2026, 11, 21, 0, 0, 0, DateTimeKind.Utc));

        retired.Should().Be(2);
        var rows = t.Db.Vulnerabilities.ToList();
        rows.Count(r => r.Status == FindingStatus.FalsePositive).Should().Be(2);
        rows.Single(r => r.Description.StartsWith("[OpenSSH")).Status.Should().Be(FindingStatus.Open);
        rows.Single(r => r.ConfidenceLevel.StartsWith("NVD CPE")).Status.Should().Be(FindingStatus.Open);
        rows.Single(r => r.ConfidenceLevel.StartsWith("Heuristic")).Status.Should().Be(FindingStatus.Open);
        rows.Where(r => r.Status == FindingStatus.FalsePositive).Should().OnlyContain(r => r.StatusNote!.Contains("protocol name"));

        (await FindingStore.RetireObsoleteKeywordFindingsAsync(t.Db)).Should().Be(0, "running it again changes nothing");
    }
}
