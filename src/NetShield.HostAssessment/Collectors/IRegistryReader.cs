using System.Runtime.Versioning;
using Microsoft.Win32;

namespace NetShield.Agent.Collectors;

/// <summary>Read-only view of the registry, so every check can be tested with a fake instead of a real machine.</summary>
public interface IRegistryReader
{
    object? GetValue(RegistryHive hive, RegistryView view, string subKey, string valueName);
    IReadOnlyList<string> GetSubKeyNames(RegistryHive hive, RegistryView view, string subKey);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsRegistryReader : IRegistryReader
{
    public object? GetValue(RegistryHive hive, RegistryView view, string subKey, string valueName)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(subKey);
            return key?.GetValue(valueName);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null; // unreadable is reported as "unknown", never as a pass
        }
    }

    public IReadOnlyList<string> GetSubKeyNames(RegistryHive hive, RegistryView view, string subKey)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(subKey);
            return key?.GetSubKeyNames() ?? Array.Empty<string>();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return Array.Empty<string>();
        }
    }
}

public static class RegistryValues
{
    /// <summary>Registry numbers arrive as int, long or text depending on how they were written.</summary>
    public static int? AsInt(object? value) => value switch
    {
        int i => i,
        long l when l is >= int.MinValue and <= int.MaxValue => (int)l,
        string s when int.TryParse(s.Trim(), out var parsed) => parsed,
        _ => null,
    };
}
