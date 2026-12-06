namespace NetShield.Desktop.ViewModels;

/// <summary>
/// The original spec treats "Password Security Lab" as one module with
/// several sub-features (strength analysis, offline hash audit, Windows
/// Wi-Fi credential recovery) — this composes the three as tabs under
/// the single "Password Security Lab" nav item, rather than splitting
/// them into separate top-level screens that don't match the spec's own
/// structure.
/// </summary>
public class PasswordLabHubViewModel
{
    public PasswordSecurityLabViewModel StrengthAnalysis { get; }
    public HashAuditViewModel HashAudit { get; }
    public WifiCredentialRecoveryViewModel WifiCredentialRecovery { get; }

    public PasswordLabHubViewModel(
        PasswordSecurityLabViewModel strengthAnalysis,
        HashAuditViewModel hashAudit,
        WifiCredentialRecoveryViewModel wifiCredentialRecovery)
    {
        StrengthAnalysis = strengthAnalysis;
        HashAudit = hashAudit;
        WifiCredentialRecovery = wifiCredentialRecovery;
    }
}
