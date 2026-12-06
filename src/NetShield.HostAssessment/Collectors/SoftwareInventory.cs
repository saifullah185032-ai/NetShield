using Microsoft.Win32;

namespace NetShield.Agent.Collectors;

/// <summary>Installed programs, as listed in "Apps and features": the registry Uninstall keys (64-bit, 32-bit and per-user).
/// Name, version and publisher only; nothing is read from inside the programs.</summary>
public static class SoftwareInventory
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public static List<SoftwareItem> Collect(IRegistryReader registry)
    {
        var found = new Dictionary<string, SoftwareItem>(StringComparer.OrdinalIgnoreCase);
        var places = new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64),
            (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.CurrentUser, RegistryView.Default),
        };

        foreach (var (hive, view) in places)
        {
            foreach (var sub in registry.GetSubKeyNames(hive, view, UninstallKey))
            {
                var path = UninstallKey + "\\" + sub;
                var name = (registry.GetValue(hive, view, path, "DisplayName") as string)?.Trim();
                if (string.IsNullOrWhiteSpace(name)) continue;
                if (RegistryValues.AsInt(registry.GetValue(hive, view, path, "SystemComponent")) == 1) continue; // hidden plumbing

                var version = Clean(registry.GetValue(hive, view, path, "DisplayVersion") as string);
                var publisher = Clean(registry.GetValue(hive, view, path, "Publisher") as string);
                found.TryAdd($"{name}|{version}", new SoftwareItem(name, version, publisher));
            }
        }

        return found.Values.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
