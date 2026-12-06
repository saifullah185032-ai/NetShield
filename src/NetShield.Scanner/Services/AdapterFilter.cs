using System.Text.RegularExpressions;

namespace NetShield.Scanner.Services;

/// <summary>
/// Windows lists every NDIS filter binding as a separate "adapter" ("Ethernet 3-WFP Native MAC
/// Layer LightWeight Filter-0000", "...-Npcap Packet Driver (NPCAP)-0000", "...-QoS Packet
/// Scheduler-0000", VPN/virtual-switch filters). They are plumbing, not networks, and buried the
/// real adapters in a list of 50 rows.
/// </summary>
public static partial class AdapterFilter
{
    // Filter bindings always look like "<adapter>-<driver/filter description>-0000": a hyphen, a
    // description naming the plumbing, and a four-digit instance suffix. Real adapters ("Ethernet 4",
    // "Wi-Fi", "OpenVPN Wintun", "Local Area Connection* 1") never end in that suffix.
    [GeneratedRegex(@"-[^\r\n]*(WFP|QoS|Npcap|NDIS|Filter|Scheduler|Driver)[^\r\n]*-\d{4}$", RegexOptions.IgnoreCase)]
    private static partial Regex FilterBindingPattern();

    public static bool IsFilterBinding(string? adapterName) =>
        !string.IsNullOrWhiteSpace(adapterName) && FilterBindingPattern().IsMatch(adapterName);

    // Windows pseudo-adapters that are not networks (tunnel transition technologies, the kernel debugger NIC).
    private static readonly string[] PseudoAdapterNames =
        { "6to4 Adapter", "Kernel Debugger", "IP-HTTPS", "Teredo", "isatap", "Loopback Pseudo-Interface" };

    /// <summary>A tunnel/PPP adapter with no address, or one of the well-known pseudo-adapters: not worth a row.</summary>
    public static bool IsPseudoAdapter(AdapterInfo adapter)
    {
        if (PseudoAdapterNames.Any(n => adapter.Name.Contains(n, StringComparison.OrdinalIgnoreCase))) return true;
        var noAddress = string.IsNullOrWhiteSpace(adapter.IpAddress);
        // "Local Area Connection* N" are Wi-Fi Direct / hosted-network virtual adapters: only worth a row when they have an address.
        if (noAddress && adapter.Name.StartsWith("Local Area Connection*", StringComparison.OrdinalIgnoreCase)) return true;
        return noAddress && (string.Equals(adapter.Type, "Tunnel", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(adapter.Type, "Ppp", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Real adapters first (those with an IPv4 address), filter bindings dropped.</summary>
    public static List<AdapterInfo> Meaningful(IEnumerable<AdapterInfo> adapters) =>
        adapters.Where(a => !IsFilterBinding(a.Name) && !IsPseudoAdapter(a))
                .OrderByDescending(a => !string.IsNullOrWhiteSpace(a.IpAddress) && !(a.IpAddress?.StartsWith("169.254.") ?? false))
                .ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
                .ToList();
}
