using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace NetShield.Scanner.Services;

public record AdapterInfo(
    string Name,
    string Type,
    string? MacAddress,
    string? IpAddress,
    string? SubnetMask,
    bool IsActive);

public record NetworkConnectionInfo(
    List<AdapterInfo> Adapters,
    AdapterInfo? PrimaryAdapter,
    string? DefaultGateway,
    List<string> DnsServers,
    string? Subnet);

/// <summary>
/// Detects network adapters, the currently-active connection, and basic
/// IP configuration using the standard .NET networking APIs — no raw
/// sockets, no elevated privileges required.
/// </summary>
public class NetworkInfoService
{
    public NetworkConnectionInfo GetCurrentConnectionInfo()
    {
        var adapters = new List<AdapterInfo>();
        AdapterInfo? primary = null;
        string? gateway = null;
        var dnsServers = new List<string>();
        string? subnet = null;

        AdapterInfo? bestCandidate = null;
        IPInterfaceProperties? bestProps = null;
        UnicastIPAddressInformation? bestIpv4 = null;

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

            var props = nic.GetIPProperties();
            var ipv4 = props.UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);

            var info = new AdapterInfo(
                Name: nic.Name,
                Type: DescribeType(nic.NetworkInterfaceType),
                MacAddress: nic.GetPhysicalAddress()?.ToString(),
                IpAddress: ipv4?.Address.ToString(),
                SubnetMask: ipv4?.IPv4Mask?.ToString(),
                IsActive: nic.OperationalStatus == OperationalStatus.Up);

            adapters.Add(info);

            if (!info.IsActive || ipv4 is null) continue;

            // Skip link-local/APIPA (169.254.x.x) — it means "no DHCP lease",
            // not a usable network, and should never be picked as primary.
            var isApipa = ipv4.Address.GetAddressBytes() is [169, 254, _, _];
            if (isApipa) continue;

            var hasGateway = props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork);

            // Prefer the first active, non-APIPA adapter that actually has a
            // default gateway (i.e. it's the one providing real connectivity,
            // not a VPN/virtual adapter sitting idle).
            if (bestCandidate is null || (hasGateway && bestProps?.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork) != true))
            {
                bestCandidate = info;
                bestProps = props;
                bestIpv4 = ipv4;
            }
        }

        if (bestCandidate != null && bestProps != null && bestIpv4 != null)
        {
            primary = bestCandidate;
            subnet = ComputeSubnetCidr(bestIpv4.Address, bestIpv4.IPv4Mask);

            var gw = bestProps.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork);
            gateway = gw?.Address.ToString();

            dnsServers.AddRange(bestProps.DnsAddresses
                .Where(d => d.AddressFamily == AddressFamily.InterNetwork)
                .Select(d => d.ToString()));
        }

        return new NetworkConnectionInfo(adapters, primary, gateway, dnsServers, subnet);
    }

    private static string? ComputeSubnetCidr(IPAddress address, IPAddress? mask)
    {
        if (mask is null) return null;
        var addrBytes = address.GetAddressBytes();
        var maskBytes = mask.GetAddressBytes();
        var networkBytes = new byte[addrBytes.Length];
        for (var i = 0; i < addrBytes.Length; i++)
            networkBytes[i] = (byte)(addrBytes[i] & maskBytes[i]);

        var prefixLength = maskBytes.Sum(b => CountSetBits(b));
        return $"{new IPAddress(networkBytes)}/{prefixLength}";
    }

    private static int CountSetBits(byte b)
    {
        var count = 0;
        while (b != 0) { count += b & 1; b >>= 1; }
        return count;
    }

    /// <summary>Windows reports some virtual adapters (OpenVPN, other tunnels) with an interface type that has no name in the .NET enum,
    /// which printed as a bare number ("53"). Give those a readable label.</summary>
    internal static string DescribeType(NetworkInterfaceType type) =>
        Enum.IsDefined(type) ? type.ToString()
        : (int)type == 53 ? "Virtual (VPN)"
        : $"Other ({(int)type})";
}
