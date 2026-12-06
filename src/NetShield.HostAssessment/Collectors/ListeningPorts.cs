using System.Net;
using System.Net.NetworkInformation;

namespace NetShield.Agent.Collectors;

/// <summary>What this machine is listening on, and for whom. The bind address matters: a service on 127.0.0.1 cannot be
/// reached from the network, one on 0.0.0.0 can. (A network scan from outside cannot see that difference.)</summary>
public static class ListeningPorts
{
    public static string Scope(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)) return "loopback only";
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return "all interfaces";
        return "specific address";
    }

    /// <summary>The program name for a process id, or null when it cannot be read (it exited, or needs more rights).</summary>
    public static string? ProcessName(int processId)
    {
        if (processId == 0) return "System Idle Process";
        if (processId == 4) return "System";
        try
        {
            using var process = System.Diagnostics.Process.GetProcessById(processId);
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    public static List<ListeningPort> Collect()
    {
        var properties = IPGlobalProperties.GetIPGlobalProperties();

        // Preferred: the owner table, which also says WHICH PROGRAM listens. Fallback: the plain list (no program names).
        var owners = TcpOwners.Collect();
        var tcp = owners.Count > 0
            ? owners.Select(o => new ListeningPort("TCP", o.Address.ToString(), o.Port, Scope(o.Address), o.ProcessId, ProcessName(o.ProcessId)))
            : properties.GetActiveTcpListeners()
                .Select(e => new ListeningPort("TCP", e.Address.ToString(), e.Port, Scope(e.Address)));
        var udp = properties.GetActiveUdpListeners()
            .Select(e => new ListeningPort("UDP", e.Address.ToString(), e.Port, Scope(e.Address)));

        return tcp.Concat(udp).Distinct().OrderBy(p => p.Port).ThenBy(p => p.Protocol, StringComparer.Ordinal).ToList();
    }
}
