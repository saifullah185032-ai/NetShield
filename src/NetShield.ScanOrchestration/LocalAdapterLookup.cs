using System.Net.NetworkInformation;

namespace NetShield.ScanOrchestration;

/// <summary>
/// Nmap never reports the MAC address of the machine it runs on (the local host is not
/// reached over ARP), so the scanning PC showed a blank MAC in every device list. This
/// asks the operating system instead: if the discovered IP belongs to one of this machine's
/// own adapters, its MAC is known locally.
/// </summary>
public static class LocalAdapterLookup
{
    public static string? TryGetOwnMac(string ipAddress)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                var ownsAddress = nic.GetIPProperties().UnicastAddresses
                    .Any(a => a.Address.ToString() == ipAddress);
                if (!ownsAddress) continue;

                var mac = FormatMac(nic.GetPhysicalAddress().GetAddressBytes());
                if (mac != null) return mac;
            }
        }
        catch (NetworkInformationException)
        {
            // Adapter state changed mid-enumeration; a missing MAC is harmless.
        }
        return null;
    }

    public const string RandomizedMacLabel = "Randomized (private) MAC";

    /// <summary>
    /// True when the "locally administered" bit (0x02 of the first byte) is set. Phones and tablets use such
    /// addresses on purpose (Private Wi-Fi Address on iOS/Android) so they cannot be tracked or identified by
    /// manufacturer; a vendor lookup is impossible for them, and they are usually quiet devices with no open ports.
    /// </summary>
    public static bool IsLocallyAdministered(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac) || mac.Length < 2) return false;
        return byte.TryParse(mac.AsSpan(0, 2), System.Globalization.NumberStyles.HexNumber,
                   System.Globalization.CultureInfo.InvariantCulture, out var first) && (first & 0x02) != 0;
    }

    /// <summary>"AA:BB:CC:DD:EE:FF", or null for anything that is not a 6-byte, non-zero MAC.</summary>
    public static string? FormatMac(byte[]? bytes)
    {
        if (bytes is not { Length: 6 } || bytes.All(b => b == 0)) return null;
        return string.Join(':', bytes.Select(b => b.ToString("X2")));
    }
}
