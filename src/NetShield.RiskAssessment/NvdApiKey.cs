using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NetShield.RiskAssessment;

/// <summary>Windows DPAPI protection for a secret: only the same Windows user on the same machine can decrypt it.</summary>
[SupportedOSPlatform("windows")]
public static class ApiKeyProtector
{
    // Extra entropy ties the blob to NetShield: another program using DPAPI as the same user cannot read it by accident.
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("NetShield.NvdApiKey.v1");

    public static string Protect(string plaintext) =>
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plaintext), Entropy, DataProtectionScope.CurrentUser));

    /// <summary>The plaintext, or null if the blob is damaged or belongs to another user/machine.</summary>
    public static string? Unprotect(string? protectedBase64)
    {
        if (string.IsNullOrWhiteSpace(protectedBase64)) return null;
        try
        {
            return Encoding.UTF8.GetString(
                ProtectedData.Unprotect(Convert.FromBase64String(protectedBase64), Entropy, DataProtectionScope.CurrentUser));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return null;
        }
    }
}

/// <summary>
/// The NVD API key as the rest of NetShield sees it. It is stored encrypted (never as plain text in settings.json) and is handed
/// to the CVE lookup through the NETSHIELD_NVD_API_KEY environment variable of THIS process only. A key saved in NetShield wins
/// for this process; removing it restores whatever value the variable had when NetShield started.
/// </summary>
public static class NvdApiKey
{
    public const string EnvironmentVariable = "NETSHIELD_NVD_API_KEY";

    private static readonly Regex Plausible = new("^[A-Za-z0-9-]{20,64}$", RegexOptions.Compiled);
    private static readonly object Gate = new();
    private static bool _captured;
    private static string? _externalValue;

    /// <summary>NVD keys are UUID-like. Anything else (spaces, line breaks, quotes) is refused: the key becomes an HTTP header,
    /// so a pasted line break must never reach it.</summary>
    public static bool IsPlausible(string? key) => key is not null && Plausible.IsMatch(key.Trim());

    public static bool HasKey(NetShieldSettings settings) => !string.IsNullOrWhiteSpace(settings.NvdApiKeyProtected);

    /// <summary>Stores the key encrypted in <paramref name="settings"/> (the caller saves). Returns false if the key is not plausible
    /// or encryption is unavailable.</summary>
    public static bool TrySet(NetShieldSettings settings, string? plainKey)
    {
        if (!OperatingSystem.IsWindows() || !IsPlausible(plainKey)) return false;
        settings.NvdApiKeyProtected = ApiKeyProtector.Protect(plainKey!.Trim());
        return true;
    }

    public static void Clear(NetShieldSettings settings) => settings.NvdApiKeyProtected = string.Empty;

    public static string? Get(NetShieldSettings settings) =>
        OperatingSystem.IsWindows() ? ApiKeyProtector.Unprotect(settings.NvdApiKeyProtected) : null;

    /// <summary>Makes the saved key (or, with none saved, the original external value) the one the CVE lookup will see.</summary>
    public static void ApplyToProcess(NetShieldSettings settings)
    {
        lock (Gate)
        {
            if (!_captured)
            {
                _externalValue = Environment.GetEnvironmentVariable(EnvironmentVariable);
                _captured = true;
            }
            Environment.SetEnvironmentVariable(EnvironmentVariable, Get(settings) ?? _externalValue);
        }
    }
}
