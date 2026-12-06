using FluentAssertions;
using NetShield.RiskAssessment;
using Xunit;

namespace NetShield.Tests;

public class ScopeGuardTests
{
    private static readonly string[] NoRestrictions = Array.Empty<string>();

    [Theory]
    [InlineData("192.168.1.0/24", true)]
    [InlineData("192.168.1.77/24", true)]   // host bits are normalized, like the engine does
    [InlineData("10.1.2.3", true)]          // a single address is a /32
    [InlineData("172.16.0.0/12", false)]    // valid private block but larger than a /16
    [InlineData("10.0.0.0/8", false)]
    [InlineData("8.8.8.8", false)]          // public
    [InlineData("1.1.1.0/24", false)]
    [InlineData("172.32.0.0/16", false)]    // just outside 172.16.0.0/12
    [InlineData("192.168.1.0/33", false)]
    [InlineData("192.168.1", false)]
    [InlineData("192.168.1.1/", false)]
    [InlineData("::1", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("192.168.1.0/24; calc", false)]
    [InlineData("٣.٣.٣.٣", false)]         // non-ASCII digits are refused
    public void Targets_are_validated_before_anything_else(string? target, bool expected)
    {
        ScopeGuard.Evaluate(target, NoRestrictions).Allowed.Should().Be(expected);
    }

    [Fact]
    public void A_subnet_inside_an_authorized_range_is_allowed_by_real_cidr_containment()
    {
        // Regression: the old check was string equality, so a /25 inside an
        // authorized /24 was refused — and "192.168.1.5/24" never matched "192.168.1.0/24".
        var authorized = new[] { "192.168.1.0/24" };

        ScopeGuard.Evaluate("192.168.1.0/25", authorized).Allowed.Should().BeTrue();
        ScopeGuard.Evaluate("192.168.1.200", authorized).Allowed.Should().BeTrue();
        ScopeGuard.Evaluate("192.168.1.5/24", authorized).Allowed.Should().BeTrue();
    }

    [Fact]
    public void A_target_outside_every_authorized_range_is_refused_with_a_reason()
    {
        var decision = ScopeGuard.Evaluate("192.168.2.0/24", new[] { "192.168.1.0/24", "10.0.0.0/24" });

        decision.Allowed.Should().BeFalse();
        decision.Reason.Should().Contain("authorized range");
    }

    [Fact]
    public void A_target_that_only_partly_overlaps_an_authorized_range_is_refused()
    {
        ScopeGuard.Evaluate("192.168.0.0/16", new[] { "192.168.1.0/24" }).Allowed.Should().BeFalse();
    }

    [Fact]
    public void If_the_authorized_list_has_only_unparseable_entries_nothing_is_allowed()
    {
        // Fails closed: a typo in the list must not turn into "scan anything".
        ScopeGuard.Evaluate("192.168.1.0/24", new[] { "not-a-range", "fd00::/8" }).Allowed.Should().BeFalse();
    }

    [Fact]
    public void Range_parsing_normalizes_host_bits_and_sizes_correctly()
    {
        Ipv4Range.TryParse("192.168.1.77/24", out var range).Should().BeTrue();
        range.Size.Should().Be(256);
        Ipv4Range.TryParse("192.168.0.0/16", out var slash16).Should().BeTrue();
        slash16.Size.Should().Be(65536);
        Ipv4Range.TryParse("0.0.0.0/0", out var everything).Should().BeTrue();
        everything.Size.Should().Be(1UL << 32);
        slash16.Contains(range).Should().BeTrue();
        range.Contains(slash16).Should().BeFalse();
    }
}
