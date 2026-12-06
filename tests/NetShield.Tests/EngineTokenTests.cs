using FluentAssertions;
using NetShield.ScanOrchestration;
using Xunit;

namespace NetShield.Tests;

// These tests change process-wide environment variables, so they live in one
// class (xUnit runs a class's tests sequentially) and restore them afterwards.
public class EngineTokenTests : IDisposable
{
    private readonly string? _savedFile = Environment.GetEnvironmentVariable("NETSHIELD_TOKEN_FILE");
    private readonly string? _savedToken = Environment.GetEnvironmentVariable("NETSHIELD_ENGINE_TOKEN");
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netshield-token-" + Guid.NewGuid().ToString("N"));

    public EngineTokenTests()
    {
        Environment.SetEnvironmentVariable("NETSHIELD_ENGINE_TOKEN", null);
        Environment.SetEnvironmentVariable("NETSHIELD_TOKEN_FILE", Path.Combine(_dir, "engine.token"));
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("NETSHIELD_TOKEN_FILE", _savedFile);
        Environment.SetEnvironmentVariable("NETSHIELD_ENGINE_TOKEN", _savedToken);
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public void A_random_token_is_created_once_and_then_reused()
    {
        var first = EngineToken.GetOrCreate();
        var second = EngineToken.GetOrCreate();

        first.Length.Should().BeGreaterOrEqualTo(32);
        first.Should().NotBe("REPLACE_WITH_GENERATED_LOCAL_TOKEN");
        second.Should().Be(first);
        File.ReadAllText(EngineToken.FilePath).Trim().Should().Be(first);
    }

    [Fact]
    public void A_token_written_by_the_engine_first_is_picked_up()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(EngineToken.FilePath, "written-by-python\n");

        EngineToken.GetOrCreate().Should().Be("written-by-python");
    }

    [Fact]
    public void The_environment_variable_overrides_the_file()
    {
        Environment.SetEnvironmentVariable("NETSHIELD_ENGINE_TOKEN", "from-env");

        EngineToken.GetOrCreate().Should().Be("from-env");
    }
}
