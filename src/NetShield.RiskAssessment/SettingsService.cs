using System.Text.Json;

namespace NetShield.RiskAssessment;

public class NetShieldSettings
{
    /// If empty, any private/link-local range is allowed (the Python
    /// engine's own hard-coded allowlist still applies regardless — see
    /// CveLookupService/scanner.py). If non-empty, Network Discovery will
    /// refuse to scan a subnet that isn't in this list — a genuine,
    /// enforced gate, not just a displayed setting.
    public List<string> AuthorizedIpRanges { get; set; } = new();

    /// <summary>Scans older than this many days are removed at startup (the two newest per network are always
    /// kept). 0 = keep everything.</summary>
    public int ScanRetentionDays { get; set; } = RetentionService.DefaultDays;

    /// <summary>"quick", "standard" (default) or "thorough": how hard Nmap tries to identify service versions.</summary>
    public string ScanIntensity { get; set; } = "standard";

    /// <summary>Hosts or ranges that are never scanned (for example the gateway, or a printer that crashes when probed).</summary>
    public List<string> ExcludedTargets { get; set; } = new();

    /// <summary>A device must miss this many consecutive monitoring checks before it is reported as gone (1-10).</summary>
    public int MonitoringMissesBeforeGone { get; set; } = MonitoringService.MissesBeforeDeviceGone;

    /// <summary>Shown on reports (cover page and Excel summary). Optional.</summary>
    public string OrganizationName { get; set; } = string.Empty;
    public string AssessorName { get; set; } = string.Empty;

    /// <summary>The NVD API key, encrypted with Windows DPAPI for the current user (base64). Never plain text. See <see cref="NvdApiKey"/>.</summary>
    public string NvdApiKeyProtected { get; set; } = string.Empty;

    /// <summary>Optional path to a PNG/JPEG/GIF (max 512 KB) shown on the HTML and PDF report cover.</summary>
    public string ReportLogoPath { get; set; } = string.Empty;

    public static readonly string[] IntensityChoices = { "quick", "standard", "thorough" };
    public const int MaxExclusions = 50;

    /// <summary>Brings every value into its valid range, so a hand-edited or corrupted settings.json can never
    /// produce an invalid scan request or a nonsensical retention period.</summary>
    public NetShieldSettings Normalize()
    {
        ScanRetentionDays = Math.Clamp(ScanRetentionDays, 0, 3650);
        MonitoringMissesBeforeGone = Math.Clamp(MonitoringMissesBeforeGone, 1, 10);

        var intensity = (ScanIntensity ?? string.Empty).Trim().ToLowerInvariant();
        ScanIntensity = IntensityChoices.Contains(intensity) ? intensity : "standard";

        ExcludedTargets = (ExcludedTargets ?? new List<string>())
            .Select(t => (t ?? string.Empty).Trim())
            .Where(t => Ipv4Range.TryParse(t, out _))
            .Distinct(StringComparer.Ordinal)
            .Take(MaxExclusions)
            .ToList();
        AuthorizedIpRanges ??= new List<string>();

        OrganizationName = Clip(OrganizationName);
        AssessorName = Clip(AssessorName);
        ReportLogoPath = (ReportLogoPath ?? string.Empty).Trim();
        NvdApiKeyProtected = (NvdApiKeyProtected ?? string.Empty).Trim();
        if (NvdApiKeyProtected.Length > 4096) NvdApiKeyProtected = string.Empty;
        if (ReportLogoPath.Length > 260) ReportLogoPath = string.Empty;
        return this;
    }

    private static string Clip(string? value)
    {
        var text = (value ?? string.Empty).Trim();
        return text.Length <= 120 ? text : text[..120];
    }
}

/// <summary>
/// Persists app-level configuration as JSON under %AppData%\NetShield —
/// this is configuration, not scan data, so it doesn't belong in the
/// SQLite database alongside devices/scans/findings.
/// </summary>
public class SettingsService
{
    private readonly string _filePath;

    public SettingsService()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetShield");
        Directory.CreateDirectory(dir);
        _filePath = Path.Combine(dir, "settings.json");
    }

    public async Task<NetShieldSettings> LoadAsync()
    {
        if (!File.Exists(_filePath)) return new NetShieldSettings();
        try
        {
            var json = await File.ReadAllTextAsync(_filePath);
            return (JsonSerializer.Deserialize<NetShieldSettings>(json) ?? new NetShieldSettings()).Normalize();
        }
        catch
        {
            // A corrupted settings file should not prevent the app from
            // starting — fall back to defaults rather than throw.
            return new NetShieldSettings();
        }
    }

    public async Task SaveAsync(NetShieldSettings settings)
    {
        settings.Normalize();
        var json = JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(_filePath, json);
    }
}
