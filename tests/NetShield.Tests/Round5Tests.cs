using ClosedXML.Excel;
using FluentAssertions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Scanner.Services;
using Xunit;

namespace NetShield.Tests;

/// <summary>A real NetShieldDbContext on an in-memory SQLite database (the same provider the app uses).</summary>
internal sealed class TestDb : IDisposable
{
    public SqliteConnection Connection { get; }
    public NetShieldDbContext Db { get; }

    public TestDb(bool createSchema = true)
    {
        Connection = new SqliteConnection("DataSource=:memory:");
        Connection.Open();
        Db = new NetShieldDbContext(new DbContextOptionsBuilder<NetShieldDbContext>().UseSqlite(Connection).Options);
        if (createSchema) Db.Database.EnsureCreated();
    }

    public void Dispose()
    {
        Db.Dispose();
        Connection.Dispose();
    }

    public long Scalar(string sql)
    {
        using var command = Connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(command.ExecuteScalar());
    }
}

public class RiskScoringV2Tests
{
    private static VulnerabilityEntity F(Severity s, string confidence = "Heuristic — rule", FindingStatus status = FindingStatus.Open) =>
        new() { Severity = s, ConfidenceLevel = confidence, Status = status };

    [Fact]
    public void Closed_findings_are_not_scored()
    {
        var r = RiskScoringService.Calculate(new[]
        {
            F(Severity.Medium),
            F(Severity.Critical, status: FindingStatus.Fixed),
            F(Severity.High, status: FindingStatus.AcceptedRisk),
            F(Severity.High, status: FindingStatus.FalsePositive),
        });

        r.Score.Should().Be(95);
        r.ClosedFindings.Should().Be(3);
        r.Explanation.Should().Contain("not scored");
    }

    [Fact]
    public void Acknowledged_findings_still_count()
    {
        RiskScoringService.Calculate(new[] { F(Severity.Medium, status: FindingStatus.Acknowledged) }).Score.Should().Be(95);
    }

    [Fact]
    public void Keyword_only_cve_matches_are_listed_but_not_scored_while_cpe_matches_are()
    {
        // Regression for the screenshots: two keyword matches on "microsoft-ds" cost 10 points on a clean network.
        var r = RiskScoringService.Calculate(new[]
        {
            F(Severity.Medium, "NVD keyword match (service-name-only search — no version was identified)"),
            F(Severity.Medium, "NVD keyword match (product+version search)"),
            F(Severity.High, "NVD CPE match (exact version, via NVD's cpeName search)"),
        });

        r.UnscoredKeywordMatches.Should().Be(2);
        r.HighCount.Should().Be(1);
        r.MediumCount.Should().Be(0);
        r.Score.Should().Be(88);
        r.Explanation.Should().Contain("only by keyword");
    }
}

public class FindingStoreTests
{
    private static readonly DateTime T0 = new(2026, 11, 18, 10, 0, 0, DateTimeKind.Utc);

    private static VulnerabilityEntity Heuristic(Guid device, string text, Severity s = Severity.Medium) => new()
    {
        DeviceId = device, Severity = s, Description = text, ConfidenceLevel = "Heuristic — port rule", Remediation = "fix it",
    };

    private static VulnerabilityEntity Cve(Guid device, string cve, string service, string tags = "") => new()
    {
        DeviceId = device, CveId = cve, Severity = Severity.High, Description = $"[{service}]{tags} some text",
        ConfidenceLevel = "NVD CPE match (exact version)",
    };

    [Fact]
    public void Key_of_a_cve_finding_ignores_the_tags_that_change_between_runs()
    {
        var device = Guid.NewGuid();

        FindingStore.Key(Cve(device, "CVE-1", "ssh OpenSSH 7.4", " [EPSS 10.0%]"))
            .Should().Be(FindingStore.Key(Cve(device, "CVE-1", "ssh OpenSSH 7.4", " [EPSS 12.5%] [CISA KEV: known exploited]")));
        FindingStore.Key(Cve(device, "CVE-1", "ssh OpenSSH 7.4"))
            .Should().NotBe(FindingStore.Key(Cve(device, "CVE-1", "http nginx 1.18")));
    }

    [Fact]
    public async Task A_second_pass_updates_in_place_and_keeps_first_seen_and_status()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();

        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix,
            new() { Heuristic(device, "SMB is exposed") }, autoResolveMissing: true, nowUtc: T0);
        var row = await t.Db.Vulnerabilities.SingleAsync();
        await FindingStore.SetStatusAsync(t.Db, row.Id, FindingStatus.Acknowledged, "on it", T0);

        var result = await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix,
            new() { Heuristic(device, "SMB is exposed") }, autoResolveMissing: true, nowUtc: T0.AddDays(1));

        result.Added.Should().Be(0);
        result.Updated.Should().Be(1);
        var again = await t.Db.Vulnerabilities.SingleAsync();
        again.Id.Should().Be(row.Id);
        again.Status.Should().Be(FindingStatus.Acknowledged);
        again.FirstDetectedUtc.Should().Be(T0);
        again.LastDetectedUtc.Should().Be(T0.AddDays(1));
    }

    [Fact]
    public async Task A_finding_that_is_no_longer_detected_is_marked_fixed_but_closed_ones_are_left_alone()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();
        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix,
            new() { Heuristic(device, "Telnet is open", Severity.Critical), Heuristic(device, "FTP is open"), Heuristic(device, "SMB is exposed") },
            autoResolveMissing: true, nowUtc: T0);
        var ftp = await t.Db.Vulnerabilities.SingleAsync(v => v.Description == "FTP is open");
        await FindingStore.SetStatusAsync(t.Db, ftp.Id, FindingStatus.AcceptedRisk, "legacy printer", T0);

        var result = await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix,
            new() { Heuristic(device, "SMB is exposed") }, autoResolveMissing: true, nowUtc: T0.AddDays(1));

        result.Resolved.Should().Be(1); // only Telnet: FTP was already closed by the user
        (await t.Db.Vulnerabilities.SingleAsync(v => v.Description == "Telnet is open")).Status.Should().Be(FindingStatus.Fixed);
        (await t.Db.Vulnerabilities.SingleAsync(v => v.Description == "FTP is open")).Status.Should().Be(FindingStatus.AcceptedRisk);
    }

    [Fact]
    public async Task Without_autoresolve_missing_findings_stay_open()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();
        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.CvePrefix, new() { Cve(device, "CVE-1", "svc a") }, false, T0);

        // A CVE pass where lookups failed or were rate limited must not "fix" anything.
        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.CvePrefix, new(), autoResolveMissing: false, nowUtc: T0.AddDays(1));

        (await t.Db.Vulnerabilities.SingleAsync()).Status.Should().Be(FindingStatus.Open);
    }

    [Fact]
    public async Task A_fixed_finding_that_comes_back_is_reopened_with_a_note()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();
        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix, new() { Heuristic(device, "Telnet is open") }, true, T0);
        await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix, new(), true, T0.AddDays(1));
        (await t.Db.Vulnerabilities.SingleAsync()).Status.Should().Be(FindingStatus.Fixed);

        var result = await FindingStore.UpsertAsync(t.Db, new() { device }, FindingStore.HeuristicPrefix,
            new() { Heuristic(device, "Telnet is open") }, true, T0.AddDays(2));

        result.Reopened.Should().Be(1);
        var row = await t.Db.Vulnerabilities.SingleAsync();
        row.Status.Should().Be(FindingStatus.Open);
        row.StatusNote.Should().Contain("Detected again");
    }

    [Fact]
    public async Task LoadCurrent_uses_the_latest_scans_network_and_collapses_duplicates()
    {
        using var t = new TestDb();
        var oldNet = new NetworkEntity { Subnet = "10.0.0.0/24" };
        var net = new NetworkEntity { Subnet = "192.168.100.0/24" };
        var oldDevice = new DeviceEntity { NetworkId = oldNet.Id, IpAddress = "10.0.0.5" };
        var device = new DeviceEntity { NetworkId = net.Id, IpAddress = "192.168.100.9" };
        t.Db.Networks.AddRange(oldNet, net);
        t.Db.Devices.AddRange(oldDevice, device);
        t.Db.Scans.Add(new ScanEntity { NetworkId = oldNet.Id, Type = ScanType.Discovery, Status = ScanStatus.Completed, CompletedUtc = T0.AddDays(-30) });
        t.Db.Scans.Add(new ScanEntity { NetworkId = net.Id, Type = ScanType.Discovery, Status = ScanStatus.Completed, CompletedUtc = T0 });
        // the same finding stored three times (older versions appended instead of replacing) + one on the old network
        for (var i = 0; i < 3; i++)
            t.Db.Vulnerabilities.Add(Heuristic(device.Id, "SMB is exposed"));
        t.Db.Vulnerabilities.Add(Heuristic(oldDevice.Id, "Telnet is open", Severity.Critical));
        await t.Db.SaveChangesAsync();

        var current = await FindingStore.LoadCurrentAsync(t.Db);

        current.NetworkId.Should().Be(net.Id);
        current.Findings.Should().ContainSingle().Which.Description.Should().Be("SMB is exposed");
    }

    [Fact]
    public async Task PurgeDuplicates_removes_the_extra_rows_only()
    {
        using var t = new TestDb();
        var device = Guid.NewGuid();
        for (var i = 0; i < 4; i++) t.Db.Vulnerabilities.Add(Heuristic(device, "SMB is exposed"));
        t.Db.Vulnerabilities.Add(Heuristic(device, "RPC is exposed", Severity.Low));
        await t.Db.SaveChangesAsync();

        (await FindingStore.PurgeDuplicatesAsync(t.Db)).Should().Be(3);
        (await t.Db.Vulnerabilities.CountAsync()).Should().Be(2);
    }
}

public class SchemaUpgraderTests
{
    private const string OldVulnerabilitiesTable = """
        CREATE TABLE Vulnerabilities (Id TEXT NOT NULL PRIMARY KEY, DeviceId TEXT NOT NULL, CveId TEXT NULL, CvssScore REAL NULL,
          Severity INTEGER NOT NULL, Description TEXT NOT NULL, Evidence TEXT NULL, ConfidenceLevel TEXT NOT NULL, Remediation TEXT NULL,
          FirstDetectedUtc TEXT NOT NULL, LastDetectedUtc TEXT NOT NULL);
        INSERT INTO Vulnerabilities VALUES ('a','d',NULL,NULL,2,'SMB','', 'Heuristic', 'x','2026-11-16','2026-11-16');
        """;

    [Fact]
    public async Task An_existing_0_4_database_gets_the_new_columns_and_its_rows_become_open()
    {
        using var t = new TestDb(createSchema: false);
        using (var cmd = t.Connection.CreateCommand()) { cmd.CommandText = OldVulnerabilitiesTable; cmd.ExecuteNonQuery(); }

        await SchemaUpgrader.ApplyAsync(t.Db);

        t.Scalar("SELECT COUNT(*) FROM pragma_table_info('Vulnerabilities') WHERE name IN ('Status','StatusNote','StatusChangedUtc')").Should().Be(3);
        t.Scalar("SELECT Status FROM Vulnerabilities").Should().Be((long)FindingStatus.Open);
        t.Scalar("PRAGMA user_version").Should().Be(SchemaUpgrader.CurrentVersion);
    }

    [Fact]
    public async Task Running_it_twice_is_harmless()
    {
        using var t = new TestDb(createSchema: false);
        using (var cmd = t.Connection.CreateCommand()) { cmd.CommandText = OldVulnerabilitiesTable; cmd.ExecuteNonQuery(); }

        await SchemaUpgrader.ApplyAsync(t.Db);
        var act = async () => await SchemaUpgrader.ApplyAsync(t.Db);

        await act.Should().NotThrowAsync();
    }

    [Fact]
    public async Task A_brand_new_database_already_has_the_columns_and_is_left_alone()
    {
        using var t = new TestDb(createSchema: true);   // created from the current model

        var act = async () => await SchemaUpgrader.ApplyAsync(t.Db);

        await act.Should().NotThrowAsync();
        t.Scalar("PRAGMA user_version").Should().Be(SchemaUpgrader.CurrentVersion);
    }
}

public class RetentionTests
{
    private static readonly DateTime Now = new(2026, 11, 18, 0, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task Old_scans_are_removed_with_their_results_but_the_two_newest_per_network_always_stay()
    {
        using var t = new TestDb();
        var net = new NetworkEntity { Subnet = "192.168.100.0/24" };
        var device = new DeviceEntity { NetworkId = net.Id, IpAddress = "192.168.100.9" };
        t.Db.Networks.Add(net);
        t.Db.Devices.Add(device);
        var ages = new[] { 400, 300, 200, 10 };
        foreach (var age in ages)
        {
            var scan = new ScanEntity { NetworkId = net.Id, Type = ScanType.Discovery, Status = ScanStatus.Completed, CompletedUtc = Now.AddDays(-age) };
            t.Db.Scans.Add(scan);
            t.Db.ScanResults.Add(new ScanResultEntity { ScanId = scan.Id, DeviceId = device.Id, Port = 80, Service = "http" });
        }
        await t.Db.SaveChangesAsync();

        var removed = await RetentionService.PurgeOldScansAsync(t.Db, 180, Now);

        removed.Should().Be(2); // the 400- and 300-day-old scans; the 200-day-old one is protected as the 2nd newest
        (await t.Db.Scans.CountAsync()).Should().Be(2);
        (await t.Db.ScanResults.CountAsync()).Should().Be(2);
    }

    [Fact]
    public async Task Zero_days_keeps_everything()
    {
        using var t = new TestDb();
        t.Db.Scans.Add(new ScanEntity { NetworkId = Guid.NewGuid(), Type = ScanType.Discovery, Status = ScanStatus.Completed, CompletedUtc = Now.AddDays(-999) });
        await t.Db.SaveChangesAsync();

        (await RetentionService.PurgeOldScansAsync(t.Db, 0, Now)).Should().Be(0);
    }
}

public class IdentityAndExportTests
{
    [Theory]
    [InlineData("92:55:6C:62:0E:17", true)]   // the screenshot's phones: private/random MACs
    [InlineData("3E:DD:26:18:10:A1", true)]
    [InlineData("5C:B2:6D:78:6B:08", false)]
    [InlineData("D8:CC:98:BB:2E:15", false)]
    [InlineData("48:A4:72:B0:DE:70", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("zz:00", false)]
    public void Locally_administered_macs_are_recognised(string? mac, bool expected) =>
        LocalAdapterLookup.IsLocallyAdministered(mac).Should().Be(expected);

    [Fact]
    public void Monitoring_follows_a_device_by_mac_so_a_new_address_is_not_a_new_device()
    {
        var before = new DeviceEntity { IpAddress = "192.168.100.5", MacAddress = "d0:c2:4e:37:2e:a6" };
        var after = new DeviceEntity { IpAddress = "192.168.100.77", MacAddress = "D0:C2:4E:37:2E:A6" };
        var noMac = new DeviceEntity { IpAddress = "192.168.100.9" };

        MonitoringService.Identity(before).Should().Be(MonitoringService.Identity(after));
        MonitoringService.Identity(noMac).Should().Be("ip:192.168.100.9");
    }

    [Fact]
    public void Audit_log_csv_quotes_fields_and_neutralises_formulas()
    {
        var csv = LogCsv.AuditLogs(new[]
        {
            new AuditLogEntity { UserId = "me", Action = "ScanRun", Details = "10.0.0.0/24, 5 devices", TimestampUtc = DateTime.UtcNow },
            new AuditLogEntity { UserId = "me", Action = "X", Details = "=HYPERLINK(\"http://evil\")", TimestampUtc = DateTime.UtcNow },
        });

        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        lines[0].Should().Be("Time,User,Action,Details");
        lines[1].Should().EndWith("\"10.0.0.0/24, 5 devices\"");
        lines[2].Should().Contain("'=HYPERLINK").And.NotContain(",=HYPERLINK");
    }

    [Fact]
    public void Security_events_csv_has_the_expected_columns()
    {
        var csv = LogCsv.SecurityEvents(new[]
        {
            new SecurityEventEntity { EventType = "MonitoringNewDevice", Severity = Severity.Medium, Description = "New device: 192.168.1.5" },
        });

        csv.Should().StartWith("Time,Type,Severity,Description").And.Contain("MonitoringNewDevice,Medium,New device: 192.168.1.5");
    }

    [Fact]
    public void Pseudo_adapters_without_an_address_are_hidden_but_real_ones_are_kept()
    {
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("6to4 Adapter", "Tunnel", null, null, null, false)).Should().BeTrue();
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("Local Area Connection* 3", "Tunnel", null, null, null, false)).Should().BeTrue();
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("Ethernet (Kernel Debugger)", "Ethernet", null, null, null, false)).Should().BeTrue();
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("Wi-Fi", "Wireless80211", "48:A4:72:B0:DE:70", null, null, false)).Should().BeFalse();
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("Ethernet 2", "Ethernet", null, "169.254.174.156", null, false)).Should().BeFalse();
        AdapterFilter.IsPseudoAdapter(new AdapterInfo("OpenVPN Wintun", "53", null, "10.8.0.2", null, true)).Should().BeFalse();
    }

    [Fact]
    public void Excel_findings_sheet_shows_status_and_the_reason()
    {
        var device = new DeviceEntity { IpAddress = "192.168.1.9" };
        var finding = new VulnerabilityEntity
        {
            DeviceId = device.Id, Severity = Severity.Medium, Description = "FTP is open", ConfidenceLevel = "Heuristic",
            Status = FindingStatus.AcceptedRisk, StatusNote = "legacy printer, isolated VLAN",
        };
        var findings = new List<VulnerabilityEntity> { finding };
        var data = new ExcelReportData("192.168.1.0/24", DateTime.UtcNow, new() { device }, new(), findings,
            RiskScoringService.Calculate(findings), DateTime.Now);

        var stream = new MemoryStream();
        ExcelWorkbookBuilder.Build(stream, data);
        stream.Position = 0;
        using var wb = new XLWorkbook(stream);
        var sheet = wb.Worksheet("Findings");

        sheet.Cell(1, 8).GetString().Should().Be("Status");
        sheet.Cell(2, 8).GetString().Should().Be("AcceptedRisk");
        sheet.Cell(2, 10).GetString().Should().Be("legacy printer, isolated VLAN");
    }
}
