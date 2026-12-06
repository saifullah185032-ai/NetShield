namespace NetShield.Application.DTOs;

public record DiscoveredDeviceDto(
    string IpAddress,
    string? MacAddress,
    string? Hostname,
    string? Manufacturer,
    List<int> OpenPorts,
    Dictionary<int, string> Services,
    // CPE identifiers Nmap reported per port (e.g. "cpe:/a:openbsd:openssh:7.4"); optional so older
    // stored scans and older engines still deserialize.
    Dictionary<int, List<string>>? Cpes = null,
    // port -> true when Nmap confirmed the service by probing, false when it only guessed from the port number
    Dictionary<int, bool>? ServiceConfirmed = null);

public static class DeviceRawJson
{
    /// <summary>The device as stored in a ScanResult.RawJson, or null when empty/unreadable. Never throws.</summary>
    public static DiscoveredDeviceDto? Read(string? rawJson)
    {
        if (string.IsNullOrWhiteSpace(rawJson)) return null;
        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<DiscoveredDeviceDto>(
                rawJson, new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    /// <summary>Reads the per-port CPEs back out of a stored ScanResult.RawJson (the device is
    /// serialized there once, on its first row). Never throws: bad or empty JSON means "no CPEs".</summary>
    public static Dictionary<int, List<string>>? ReadCpes(string? rawJson)
    {
        if (string.IsNullOrWhiteSpace(rawJson)) return null;
        try
        {
            var device = System.Text.Json.JsonSerializer.Deserialize<DiscoveredDeviceDto>(
                rawJson, new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            return device?.Cpes is { Count: > 0 } cpes ? cpes : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }
}

public record ScanResultDto(
    string ScanId,
    string Status,
    DateTime CompletedUtc,
    List<DiscoveredDeviceDto> Devices);

public record WifiNetworkDto(
    string Ssid,
    string? Bssid,
    int SignalStrengthPercent,
    string Encryption,
    bool WpsEnabled,
    int Channel);

public record VulnerabilityFindingDto(
    string DeviceIp,
    string? CveId,
    double? CvssScore,
    string Severity,
    string Description,
    string ConfidenceLevel,
    string? Remediation);

public record PortDetailDto(int Port, string Protocol, string State, string Service, string Product, string Version, string ExtraInfo,
    List<string>? Cpes = null, string? Method = null);

public record PortScanResultDto(string TargetIp, bool IsUp, List<PortDetailDto> Ports);

public record TrafficInterfaceDto(string Index, string Device, string Description)
{
    // A record's default ToString() prints "TrafficInterfaceDto { Index = ..., Device = ..., ... }"
    // — fine for debugging, but it's exactly what showed up in the UI's
    // interface dropdown instead of a readable name. WPF's DisplayMemberPath
    // should handle this independently, but wasn't reliably doing so with a
    // fully custom ComboBox template; overriding ToString() is a more robust
    // fix than debugging that template's internals, since WPF falls back to
    // an item's ToString() whenever no explicit display binding applies.
    public override string ToString() => string.IsNullOrWhiteSpace(Description) ? Device : Description;
}

public record TrafficTalkerDto(string Pair, int Count);

/// Per-packet metadata only — timestamp, addresses, protocol name, length.
/// Never includes payload content, per the Traffic Analysis module's
/// explicit "metadata only" design (see capture.py's module docstring).
public record TrafficPacketDto(string Time, string Source, string Destination, string Protocol, int Length);

public record TrafficSummaryDto(
    int DurationSeconds,
    int TotalPackets,
    long TotalBytes,
    Dictionary<string, int> ProtocolCounts,
    List<TrafficTalkerDto> TopTalkers,
    List<string> DnsQueries,
    List<string> UnencryptedFindings,
    List<TrafficPacketDto> Packets,
    bool PacketsListTruncated);
