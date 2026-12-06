using NetShield.ScanOrchestration;

namespace NetShield.RiskAssessment;

public sealed class SettingsScanOptionsProvider : IScanOptionsProvider
{
    private readonly SettingsService _settings;

    public SettingsScanOptionsProvider(SettingsService settings)
    {
        _settings = settings;
    }

    public async Task<ScanOptions> GetAsync()
    {
        var s = await _settings.LoadAsync();
        return new ScanOptions(s.ScanIntensity, s.ExcludedTargets.ToList());
    }
}
