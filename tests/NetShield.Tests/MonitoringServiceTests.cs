using FluentAssertions;
using NetShield.RiskAssessment;
using Xunit;

namespace NetShield.Tests;

public class MonitoringServiceTests
{
    [Fact]
    public void No_change_between_checks_produces_no_diff()
    {
        var previous = new HashSet<string> { "10.0.0.1", "10.0.0.2" };
        var current = new HashSet<string> { "10.0.0.1", "10.0.0.2" };

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.NewIps.Should().BeEmpty();
        diff.MissingIps.Should().BeEmpty();
    }

    [Fact]
    public void A_newly_appeared_device_is_reported_as_new_not_missing()
    {
        var previous = new HashSet<string> { "10.0.0.1" };
        var current = new HashSet<string> { "10.0.0.1", "10.0.0.2" };

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.NewIps.Should().ContainSingle().Which.Should().Be("10.0.0.2");
        diff.MissingIps.Should().BeEmpty();
    }

    [Fact]
    public void A_device_that_stopped_responding_is_reported_as_missing_not_new()
    {
        var previous = new HashSet<string> { "10.0.0.1", "10.0.0.2" };
        var current = new HashSet<string> { "10.0.0.1" };

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.MissingIps.Should().ContainSingle().Which.Should().Be("10.0.0.2");
        diff.NewIps.Should().BeEmpty();
    }

    [Fact]
    public void Simultaneous_new_and_missing_devices_are_both_reported_correctly()
    {
        var previous = new HashSet<string> { "10.0.0.1", "10.0.0.2" };
        var current = new HashSet<string> { "10.0.0.1", "10.0.0.3" };

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.NewIps.Should().ContainSingle().Which.Should().Be("10.0.0.3");
        diff.MissingIps.Should().ContainSingle().Which.Should().Be("10.0.0.2");
    }

    [Fact]
    public void Empty_previous_set_treats_every_current_device_as_new()
    {
        // This is the "first check ever" scenario — MonitoringService
        // itself skips calling this on the very first check (nothing to
        // meaningfully compare yet), but the pure function's own
        // behavior for an empty baseline should still be correct and
        // predictable on its own terms.
        var previous = new HashSet<string>();
        var current = new HashSet<string> { "10.0.0.1", "10.0.0.2" };

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.NewIps.Should().HaveCount(2);
        diff.MissingIps.Should().BeEmpty();
    }

    [Fact]
    public void Empty_current_set_treats_every_previous_device_as_missing()
    {
        var previous = new HashSet<string> { "10.0.0.1", "10.0.0.2" };
        var current = new HashSet<string>();

        var diff = MonitoringService.DiffDevices(previous, current);

        diff.MissingIps.Should().HaveCount(2);
        diff.NewIps.Should().BeEmpty();
    }
}
