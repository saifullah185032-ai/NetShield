using FluentAssertions;
using NetShield.Domain.Entities;
using NetShield.Scanner.Services;
using NetShield.WifiAudit;
using Xunit;

namespace NetShield.Tests;

public class WifiAuditAnalyzerTests
{
    private readonly WifiAuditAnalyzer _sut = new();

    [Fact]
    public void Open_network_is_flagged_high_severity()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("CoffeeShop-Guest", false, SecurityEnabled: false, SignalQualityPercent: 80,
                AuthAlgorithm: 1 /* Open */, CipherAlgorithm: 0)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().ContainSingle(f => f.Severity == Severity.High && f.Message.Contains("open"));
    }

    [Fact]
    public void Wep_network_is_flagged_critical()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("OldRouter", false, SecurityEnabled: true, SignalQualityPercent: 60,
                AuthAlgorithm: 2 /* WEP */, CipherAlgorithm: 1)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().ContainSingle(f => f.Severity == Severity.Critical && f.Message.Contains("WEP"));
    }

    [Fact]
    public void Wpa2_network_is_flagged_low_not_critical()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("HomeWifi", true, SecurityEnabled: true, SignalQualityPercent: 90,
                AuthAlgorithm: 7 /* RSNA-PSK / WPA2-PSK */, CipherAlgorithm: 4 /* CCMP */)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().ContainSingle(f => f.Severity == Severity.Low);
    }

    [Fact]
    public void Wpa3_network_produces_only_an_informational_note()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("ModernWifi", true, SecurityEnabled: true, SignalQualityPercent: 95,
                AuthAlgorithm: 8 /* WPA3-SAE */, CipherAlgorithm: 4)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().ContainSingle(f => f.Severity == Severity.Informational);
    }

    [Fact]
    public void Weak_signal_adds_an_additional_finding_alongside_encryption_finding()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("FarAwayAP", false, SecurityEnabled: true, SignalQualityPercent: 10,
                AuthAlgorithm: 7, CipherAlgorithm: 4)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().Contain(f => f.Message.Contains("Very weak signal"));
    }

    [Fact]
    public void Wps_is_never_asserted_true_without_real_detection_capability()
    {
        // Regression guard for a specific product requirement: the WLAN API
        // path this analyzer consumes cannot detect WPS, so the field must
        // always be false here rather than a guessed/default "true".
        var networks = new List<WifiNetworkInfo>
        {
            new("AnyNetwork", false, SecurityEnabled: true, SignalQualityPercent: 50, AuthAlgorithm: 7, CipherAlgorithm: 4)
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Audits.Should().OnlyContain(a => a.WpsEnabled == false);
    }

    [Fact]
    public void Identical_access_points_sharing_an_SSID_produce_one_finding_not_one_per_AP()
    {
        // Regression test: a mesh/multi-AP network reporting the same SSID
        // from two access points with identical encryption previously
        // produced the exact same finding twice (confirmed via a user
        // screenshot showing "HS-Home 5G" duplicated).
        var networks = new List<WifiNetworkInfo>
        {
            new("HS-Home 5G", true, SecurityEnabled: true, SignalQualityPercent: 91, AuthAlgorithm: 7, CipherAlgorithm: 4),
            new("HS-Home 5G", true, SecurityEnabled: true, SignalQualityPercent: 92, AuthAlgorithm: 7, CipherAlgorithm: 4),
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().ContainSingle(f => f.Severity == Severity.Low);
        summary.Audits.Should().ContainSingle();
        summary.Audits[0].SignalStrengthPercent.Should().Be(92); // strongest of the two
    }

    [Fact]
    public void Same_SSID_with_different_encryption_across_access_points_is_flagged()
    {
        var networks = new List<WifiNetworkInfo>
        {
            new("OfficeWifi", false, SecurityEnabled: true, SignalQualityPercent: 80, AuthAlgorithm: 7 /* WPA2 */, CipherAlgorithm: 4),
            new("OfficeWifi", false, SecurityEnabled: false, SignalQualityPercent: 75, AuthAlgorithm: 1 /* Open */, CipherAlgorithm: 0),
        };

        var summary = _sut.Analyze(networks, Guid.NewGuid());

        summary.Findings.Should().Contain(f => f.Message.Contains("different encryption configurations"));
    }

    [Fact]
    public void Empty_network_list_produces_empty_summary()
    {
        var summary = _sut.Analyze(new List<WifiNetworkInfo>(), Guid.NewGuid());

        summary.Audits.Should().BeEmpty();
        summary.Findings.Should().BeEmpty();
    }
}
