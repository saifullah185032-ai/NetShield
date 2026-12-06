namespace NetShield.ScanOrchestration;

/// <summary>How a discovery scan should be run. The engine accepts only these named choices, never raw Nmap flags.</summary>
/// <param name="Intensity">"quick", "standard" or "thorough" (how hard Nmap tries to identify service versions).</param>
/// <param name="Exclude">IPv4 addresses/CIDR ranges Nmap must skip (for example the gateway or a fragile printer).</param>
public record ScanOptions(string Intensity = "standard", IReadOnlyList<string>? Exclude = null);

/// <summary>Supplies the current scan options (from the saved settings) to the orchestrator, so Network Discovery,
/// Device Monitoring and the Ethical Hacking Lab all honour the same Configuration without each being changed.</summary>
public interface IScanOptionsProvider
{
    Task<ScanOptions> GetAsync();
}
