using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.RiskAssessment;
using NetShield.Scanner.Services;

namespace NetShield.Desktop.ViewModels;

public partial class WifiProfileRow : ObservableObject
{
    public string Name { get; }
    [ObservableProperty] private string revealedKey = string.Empty;
    [ObservableProperty] private bool isRevealed;

    public WifiProfileRow(string name) => Name = name;
}

public partial class WifiCredentialRecoveryViewModel : ObservableObject
{
    private readonly WifiCredentialService _wifiCredentialService = new();
    private readonly AuditLogService _auditLog;

    public WifiCredentialRecoveryViewModel(AuditLogService auditLog)
    {
        _auditLog = auditLog;
        _ = LoadProfilesAsync();
    }

    public ObservableCollection<WifiProfileRow> Profiles { get; } = new();

    [ObservableProperty] private string statusText = "Loading saved Wi-Fi profiles...";
    [ObservableProperty] private bool isLoading;

    private async Task LoadProfilesAsync()
    {
        IsLoading = true;
        try
        {
            var profiles = await _wifiCredentialService.ListSavedProfilesAsync();
            Profiles.Clear();
            foreach (var p in profiles) Profiles.Add(new WifiProfileRow(p.Name));

            StatusText = profiles.Count == 0
                ? "No saved Wi-Fi profiles found on this machine."
                : $"{profiles.Count} saved profile(s). Click Reveal next to a network to see its saved password " +
                  "(you'll be asked to confirm each time — nothing is saved or logged).";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not list saved profiles: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    [RelayCommand]
    private async Task RevealAsync(WifiProfileRow row)
    {
        var confirm = MessageBox.Show(
            $"Reveal the saved password for \"{row.Name}\"?\n\nThis will only be shown on screen — " +
            "it is never saved to a file, logged, or sent anywhere.",
            "Confirm Password Reveal", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        try
        {
            var key = await _wifiCredentialService.RevealKeyAsync(row.Name);
            row.RevealedKey = key ?? "(no saved key — this is an open network, or it couldn't be read)";
            row.IsRevealed = true;

            // Logs only that a reveal happened and for which network name —
            // never the key itself. The network name is not sensitive on
            // its own (it's visible to anyone in range); the password is
            // what must never be persisted.
            await _auditLog.RecordAsync("WifiCredentialRevealed", $"Profile: {row.Name}");
        }
        catch (Exception ex)
        {
            StatusText = $"Could not reveal key for \"{row.Name}\": {ex.Message}";
        }
    }

    [RelayCommand]
    private void HideAll()
    {
        foreach (var p in Profiles) { p.IsRevealed = false; p.RevealedKey = string.Empty; }
        StatusText = "Revealed passwords cleared from screen.";
    }

    [RelayCommand]
    private async Task RefreshAsync() => await LoadProfilesAsync();
}
