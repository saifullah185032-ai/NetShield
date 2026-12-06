using ClosedXML.Excel;
using FluentAssertions;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;
using Xunit;

namespace NetShield.Tests;

public class SettingsNormalizeTests
{
    [Fact]
    public void Defaults_are_already_valid()
    {
        var s = new NetShieldSettings().Normalize();

        s.ScanIntensity.Should().Be("standard");
        s.ScanRetentionDays.Should().Be(RetentionService.DefaultDays);
        s.MonitoringMissesBeforeGone.Should().Be(MonitoringService.MissesBeforeDeviceGone);
        s.ExcludedTargets.Should().BeEmpty();
    }

    [Theory]
    [InlineData(-5, 0)]
    [InlineData(0, 0)]
    [InlineData(90, 90)]
    [InlineData(99999, 3650)]
    public void Retention_days_are_clamped(int input, int expected) =>
        new NetShieldSettings { ScanRetentionDays = input }.Normalize().ScanRetentionDays.Should().Be(expected);

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    [InlineData(4, 4)]
    [InlineData(50, 10)]
    public void Monitoring_grace_is_clamped_to_1_through_10(int input, int expected) =>
        new NetShieldSettings { MonitoringMissesBeforeGone = input }.Normalize().MonitoringMissesBeforeGone.Should().Be(expected);

    [Theory]
    [InlineData("quick", "quick")]
    [InlineData(" THOROUGH ", "thorough")]
    [InlineData("aggressive", "standard")]   // anything outside the menu falls back to the default
    [InlineData("", "standard")]
    [InlineData(null, "standard")]
    public void Scan_intensity_must_be_one_of_the_three_names(string? input, string expected) =>
        new NetShieldSettings { ScanIntensity = input! }.Normalize().ScanIntensity.Should().Be(expected);

    [Fact]
    public void Exclusions_keep_only_valid_ipv4_entries_without_duplicates_and_within_the_cap()
    {
        var s = new NetShieldSettings
        {
            ExcludedTargets = new() { "192.168.1.1", " 192.168.1.1 ", "192.168.1.0/28", "not-an-ip", "::1", "300.1.1.1", "" },
        }.Normalize();

        s.ExcludedTargets.Should().Equal("192.168.1.1", "192.168.1.0/28");

        var many = new NetShieldSettings { ExcludedTargets = Enumerable.Range(1, 80).Select(i => $"10.0.0.{i}").ToList() }.Normalize();
        many.ExcludedTargets.Should().HaveCount(NetShieldSettings.MaxExclusions);
    }

    [Fact]
    public void Names_are_trimmed_and_limited_to_120_characters()
    {
        var s = new NetShieldSettings { OrganizationName = "  Acme  ", AssessorName = new string('x', 500) }.Normalize();

        s.OrganizationName.Should().Be("Acme");
        s.AssessorName.Should().HaveLength(120);
    }
}

public class DatabaseBootstrapperTests
{
    [Fact]
    public async Task A_new_empty_database_gets_its_tables_and_the_current_schema_version()
    {
        using var t = new TestDb(createSchema: false);

        await DatabaseBootstrapper.ApplyAsync(t.Db);

        t.Scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('Devices','Scans','Vulnerabilities')").Should().Be(3);
        t.Scalar("PRAGMA user_version").Should().Be(SchemaUpgrader.CurrentVersion);
        t.Scalar("SELECT COUNT(*) FROM pragma_table_info('Vulnerabilities') WHERE name = 'Status'").Should().Be(1);
    }

    [Fact]
    public async Task Running_it_again_on_the_same_database_is_harmless()
    {
        using var t = new TestDb(createSchema: false);
        await DatabaseBootstrapper.ApplyAsync(t.Db);

        var act = async () => await DatabaseBootstrapper.ApplyAsync(t.Db);

        await act.Should().NotThrowAsync();
    }
}

public class ReportBrandingTests
{
    [Fact]
    public void Organization_and_assessor_appear_on_the_excel_summary_only_when_set()
    {
        static List<string> SummaryLabels(string? org, string? assessor)
        {
            var findings = new List<VulnerabilityEntity>();
            var data = new ExcelReportData("192.168.1.0/24", DateTime.UtcNow, new(), new(), findings,
                RiskScoringService.Calculate(findings), DateTime.Now, org, assessor);
            var stream = new MemoryStream();
            ExcelWorkbookBuilder.Build(stream, data);
            stream.Position = 0;
            using var wb = new XLWorkbook(stream);
            return wb.Worksheet("Summary").Column(1).CellsUsed().Select(c => c.GetString()).ToList();
        }

        var branded = SummaryLabels("Acme Bank", "J. Doe");
        branded.Should().Contain("Organization").And.Contain("Assessor");

        var plain = SummaryLabels(null, "");
        plain.Should().NotContain("Organization").And.NotContain("Assessor");
    }
}
