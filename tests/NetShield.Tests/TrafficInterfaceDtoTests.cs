using FluentAssertions;
using NetShield.Application.DTOs;
using Xunit;

namespace NetShield.Tests;

public class TrafficInterfaceDtoTests
{
    [Fact]
    public void ToString_returns_description_when_present()
    {
        // Regression test: a user screenshot showed the Traffic Analysis
        // interface dropdown displaying "TrafficInterfaceDto { Index = 2,
        // Device = \Device\..." — the record's default ToString() —
        // instead of a readable name, because WPF's DisplayMemberPath
        // wasn't reliably applying with a fully custom ComboBox template.
        var dto = new TrafficInterfaceDto("1", @"\Device\NPF_{GUID}", "Wi-Fi (Intel Wireless-AC 9560)");

        dto.ToString().Should().Be("Wi-Fi (Intel Wireless-AC 9560)");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void ToString_falls_back_to_device_identifier_when_description_is_empty(string? description)
    {
        var dto = new TrafficInterfaceDto("1", @"\Device\NPF_{GUID}", description!);

        dto.ToString().Should().Be(@"\Device\NPF_{GUID}");
    }

    [Fact]
    public void ToString_never_returns_the_records_default_representation()
    {
        var dto = new TrafficInterfaceDto("2", @"\Device\NPF_Loopback", "Npcap Loopback Adapter");

        dto.ToString().Should().NotContain("TrafficInterfaceDto {");
    }
}
