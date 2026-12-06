using FluentAssertions;
using NetShield.RiskAssessment;
using Xunit;

namespace NetShield.Tests;

public class NvdApiKeyTests : IDisposable
{
    private readonly string? _savedEnvironment = Environment.GetEnvironmentVariable(NvdApiKey.EnvironmentVariable);

    public void Dispose() => Environment.SetEnvironmentVariable(NvdApiKey.EnvironmentVariable, _savedEnvironment);

    private const string Key = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";

    [Theory]
    [InlineData("a1b2c3d4-e5f6-7890-abcd-ef1234567890", true)]
    [InlineData("  a1b2c3d4-e5f6-7890-abcd-ef1234567890  ", true)]
    [InlineData("short", false)]
    [InlineData("a1b2c3d4-e5f6-7890-abcd-ef1234567890\r\nX-Evil: 1", false)]   // header injection
    [InlineData("a1b2c3d4 e5f6 7890 abcd ef1234567890", false)]
    [InlineData("\"a1b2c3d4-e5f6-7890-abcd-ef1234567890\"", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_plausible_keys_are_accepted(string? input, bool expected) =>
        NvdApiKey.IsPlausible(input).Should().Be(expected);

    [Fact]
    public void A_saved_key_is_encrypted_and_round_trips()
    {
        var settings = new NetShieldSettings();

        NvdApiKey.TrySet(settings, Key).Should().BeTrue();

        settings.NvdApiKeyProtected.Should().NotBeNullOrEmpty().And.NotContain(Key).And.NotContain("a1b2c3d4");
        NvdApiKey.HasKey(settings).Should().BeTrue();
        NvdApiKey.Get(settings).Should().Be(Key);
    }

    [Fact]
    public void The_key_never_appears_in_the_settings_file_text()
    {
        var settings = new NetShieldSettings();
        NvdApiKey.TrySet(settings, Key);

        System.Text.Json.JsonSerializer.Serialize(settings).Should().NotContain(Key);
    }

    [Fact]
    public void A_bad_key_is_refused_and_a_damaged_blob_reads_as_no_key()
    {
        var settings = new NetShieldSettings();

        NvdApiKey.TrySet(settings, "not a key").Should().BeFalse();
        NvdApiKey.HasKey(settings).Should().BeFalse();

        settings.NvdApiKeyProtected = "AAAA-not-valid-base64!!";
        NvdApiKey.Get(settings).Should().BeNull();
        settings.NvdApiKeyProtected = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 });
        NvdApiKey.Get(settings).Should().BeNull();
    }

    [Fact]
    public void Apply_sets_the_saved_key_for_this_process_and_clearing_restores_the_external_value()
    {
        Environment.SetEnvironmentVariable(NvdApiKey.EnvironmentVariable, null);
        var settings = new NetShieldSettings();
        NvdApiKey.TrySet(settings, Key);

        NvdApiKey.ApplyToProcess(settings);
        Environment.GetEnvironmentVariable(NvdApiKey.EnvironmentVariable).Should().Be(Key);

        NvdApiKey.Clear(settings);
        NvdApiKey.ApplyToProcess(settings);
        Environment.GetEnvironmentVariable(NvdApiKey.EnvironmentVariable).Should().NotBe(Key);
    }

    [Fact]
    public void An_oversized_blob_is_dropped_by_normalisation()
    {
        var settings = new NetShieldSettings { NvdApiKeyProtected = new string('A', 5000) }.Normalize();

        settings.NvdApiKeyProtected.Should().BeEmpty();
    }
}
