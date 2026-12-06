using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public partial class ConfigurationViewModel : ObservableObject
{
    private readonly SettingsService _settingsService;

    public ConfigurationViewModel(SettingsService settingsService)
    {
        _settingsService = settingsService;
        _ = LoadAsync();
    }

    public ObservableCollection<string> AuthorizedIpRanges { get; } = new();
    public ObservableCollection<string> ExcludedTargets { get; } = new();
    public string[] IntensityChoices => NetShieldSettings.IntensityChoices;

    [ObservableProperty] private string newRangeInput = string.Empty;
    [ObservableProperty] private string? selectedRange;
    [ObservableProperty] private string newExclusionInput = string.Empty;
    [ObservableProperty] private string? selectedExclusion;
    [ObservableProperty] private string statusText = string.Empty;

    [ObservableProperty] private string selectedIntensity = "standard";
    [ObservableProperty] private string retentionDaysText = string.Empty;
    [ObservableProperty] private string missesText = string.Empty;
    [ObservableProperty] private string organizationName = string.Empty;
    [ObservableProperty] private string assessorName = string.Empty;
    [ObservableProperty] private string logoPath = string.Empty;
    [ObservableProperty] private string nvdKeyStatus = string.Empty;

    /// <summary>Set by the view from the password box (a PasswordBox cannot be data-bound). Never logged or saved as text.</summary>
    public string NewNvdKey { get; set; } = string.Empty;

    /// <summary>Raised after a key was saved or removed so the view can empty the password box.</summary>
    public event Action? NvdKeyBoxCleared;
    [ObservableProperty] private string generalStatusText = string.Empty;

    private async Task LoadAsync()
    {
        var settings = await _settingsService.LoadAsync();

        AuthorizedIpRanges.Clear();
        foreach (var r in settings.AuthorizedIpRanges) AuthorizedIpRanges.Add(r);
        ExcludedTargets.Clear();
        foreach (var r in settings.ExcludedTargets) ExcludedTargets.Add(r);

        SelectedIntensity = settings.ScanIntensity;
        RetentionDaysText = settings.ScanRetentionDays.ToString();
        MissesText = settings.MonitoringMissesBeforeGone.ToString();
        OrganizationName = settings.OrganizationName;
        AssessorName = settings.AssessorName;
        LogoPath = settings.ReportLogoPath;
        NvdKeyStatus = DescribeNvdKey(NvdApiKey.HasKey(settings));

        StatusText = AuthorizedIpRanges.Count == 0
            ? "No authorized ranges configured — NetShield can scan any private/link-local subnet it detects " +
              "(the Python engine's own hard-coded allowlist still applies regardless). Add a range below to restrict it further."
            : $"{AuthorizedIpRanges.Count} authorized range(s) configured. Only these subnets can be scanned.";
    }

    /// <summary>
    /// Load, change one thing, save. (The previous version saved a brand-new settings object containing only the
    /// ranges, which would have reset every other setting each time a range was added or removed.)
    /// </summary>
    private async Task UpdateAsync(Action<NetShieldSettings> change)
    {
        var settings = await _settingsService.LoadAsync();
        change(settings);
        await _settingsService.SaveAsync(settings);
    }

    [RelayCommand]
    private async Task AddRangeAsync()
    {
        var value = NewRangeInput.Trim();
        if (string.IsNullOrEmpty(value)) return;

        if (!System.Net.IPNetwork.TryParse(value, out _))
        {
            StatusText = $"'{value}' doesn't look like a valid CIDR range (e.g. 192.168.1.0/24).";
            return;
        }

        if (!AuthorizedIpRanges.Contains(value)) AuthorizedIpRanges.Add(value);
        NewRangeInput = string.Empty;
        await SaveRangesAsync();
    }

    [RelayCommand]
    private async Task RemoveSelectedAsync()
    {
        if (SelectedRange is null) return;
        AuthorizedIpRanges.Remove(SelectedRange);
        await SaveRangesAsync();
    }

    private async Task SaveRangesAsync()
    {
        await UpdateAsync(s => s.AuthorizedIpRanges = AuthorizedIpRanges.ToList());
        StatusText = AuthorizedIpRanges.Count == 0
            ? "Saved — no restriction configured, any private/link-local subnet can be scanned."
            : $"Saved — {AuthorizedIpRanges.Count} authorized range(s). Only these subnets can be scanned now.";
    }

    [RelayCommand]
    private async Task AddExclusionAsync()
    {
        var value = NewExclusionInput.Trim();
        if (string.IsNullOrEmpty(value)) return;

        if (!Ipv4Range.TryParse(value, out _))
        {
            GeneralStatusText = $"'{value}' is not a valid IPv4 address or CIDR range (e.g. 192.168.1.1 or 192.168.1.0/28).";
            return;
        }
        if (ExcludedTargets.Count >= NetShieldSettings.MaxExclusions)
        {
            GeneralStatusText = $"At most {NetShieldSettings.MaxExclusions} exclusions are allowed.";
            return;
        }

        if (!ExcludedTargets.Contains(value)) ExcludedTargets.Add(value);
        NewExclusionInput = string.Empty;
        await UpdateAsync(s => s.ExcludedTargets = ExcludedTargets.ToList());
        GeneralStatusText = $"Saved — {ExcludedTargets.Count} excluded host(s)/range(s). Scans skip them.";
    }

    [RelayCommand]
    private async Task RemoveExclusionAsync()
    {
        if (SelectedExclusion is null) return;
        ExcludedTargets.Remove(SelectedExclusion);
        await UpdateAsync(s => s.ExcludedTargets = ExcludedTargets.ToList());
        GeneralStatusText = $"Saved — {ExcludedTargets.Count} excluded host(s)/range(s).";
    }

    private static string DescribeNvdKey(bool saved) => saved
        ? "An NVD API key is saved (encrypted for your Windows account). CVE lookups use NVD's faster limit."
        : "No key saved: CVE lookups use NVD's public limit (about 5 requests per 30 seconds). A free key from nvd.nist.gov raises it.";

    [RelayCommand]
    private async Task SaveNvdKeyAsync()
    {
        var key = NewNvdKey.Trim();
        if (!NvdApiKey.IsPlausible(key))
        {
            NvdKeyStatus = "That does not look like an NVD API key (20-64 letters, digits or hyphens, no spaces or line breaks). Nothing was saved.";
            return;
        }

        var settings = await _settingsService.LoadAsync();
        if (!NvdApiKey.TrySet(settings, key))
        {
            NvdKeyStatus = "The key could not be encrypted on this computer, so it was not saved.";
            return;
        }
        await _settingsService.SaveAsync(settings);
        NvdApiKey.ApplyToProcess(settings);

        NewNvdKey = string.Empty;
        NvdKeyBoxCleared?.Invoke();
        NvdKeyStatus = "Saved. " + DescribeNvdKey(true);
    }

    [RelayCommand]
    private async Task RemoveNvdKeyAsync()
    {
        var settings = await _settingsService.LoadAsync();
        NvdApiKey.Clear(settings);
        await _settingsService.SaveAsync(settings);
        NvdApiKey.ApplyToProcess(settings);

        NewNvdKey = string.Empty;
        NvdKeyBoxCleared?.Invoke();
        NvdKeyStatus = "Removed. " + DescribeNvdKey(false);
    }

    [RelayCommand]
    private void BrowseLogo()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "Images (*.png;*.jpg;*.jpeg;*.gif)|*.png;*.jpg;*.jpeg;*.gif" };
        if (dialog.ShowDialog() == true) LogoPath = dialog.FileName;
    }

    [RelayCommand]
    private void ClearLogo() => LogoPath = string.Empty;

    [RelayCommand]
    private async Task SaveGeneralAsync()
    {
        if (!string.IsNullOrWhiteSpace(LogoPath))
        {
            ReportLogo.TryLoadDataUri(LogoPath, out var logoError);
            if (logoError is not null)
            {
                GeneralStatusText = logoError;
                return;
            }
        }

        if (!int.TryParse(RetentionDaysText.Trim(), out var retention) || retention < 0 || retention > 3650)
        {
            GeneralStatusText = "Keep scans for: enter a whole number of days from 0 to 3650 (0 = keep everything).";
            return;
        }
        if (!int.TryParse(MissesText.Trim(), out var misses) || misses < 1 || misses > 10)
        {
            GeneralStatusText = "Monitoring: enter a whole number from 1 to 10 for how many missed checks before a device is reported gone.";
            return;
        }

        await UpdateAsync(s =>
        {
            s.ScanIntensity = SelectedIntensity;
            s.ScanRetentionDays = retention;
            s.MonitoringMissesBeforeGone = misses;
            s.OrganizationName = OrganizationName;
            s.AssessorName = AssessorName;
            s.ReportLogoPath = LogoPath;
        });
        GeneralStatusText = "Saved. Scan intensity and exclusions apply from the next scan; monitoring changes apply when monitoring is next started; " +
                            "the retention period is applied when NetShield starts.";
    }
}
