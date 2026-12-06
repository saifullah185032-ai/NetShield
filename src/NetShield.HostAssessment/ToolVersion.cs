using System.Reflection;

namespace NetShield.Agent;

/// <summary>The version written into every report and shown by both the Agent and the desktop app.</summary>
public static class ToolVersion
{
    public static string Current { get; } =
        (typeof(ToolVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0").Split('+')[0];
}
