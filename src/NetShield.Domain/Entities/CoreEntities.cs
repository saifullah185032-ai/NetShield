namespace NetShield.Domain.Entities;

public class NetworkEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string? Ssid { get; set; }
    public string? Bssid { get; set; }
    public string Subnet { get; set; } = string.Empty;
    public string? DefaultGateway { get; set; }
    public string? DnsConfiguration { get; set; }
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
    public List<NetworkAdapterEntity> Adapters { get; set; } = new();
    public List<DeviceEntity> Devices { get; set; } = new();
}

public class NetworkAdapterEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid NetworkId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty; // Wi-Fi, Ethernet
    public string? MacAddress { get; set; }
    public string? IpAddress { get; set; }
    public bool IsActive { get; set; }
}

public class DeviceEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid NetworkId { get; set; }
    public string IpAddress { get; set; } = string.Empty;
    public string? MacAddress { get; set; }
    public string? Hostname { get; set; }
    public string? Manufacturer { get; set; }
    public bool IsOnline { get; set; }
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
    public List<ScanResultEntity> ScanResults { get; set; } = new();
}

public enum ScanType { Discovery, PortScan, WifiAudit, Vulnerability, Traffic }
public enum ScanStatus { Pending, Running, Completed, Failed, Cancelled }

public class ScanEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid NetworkId { get; set; }
    public ScanType Type { get; set; }
    public ScanStatus Status { get; set; } = ScanStatus.Pending;
    public string? PythonJobId { get; set; }
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedUtc { get; set; }
    public string? ErrorMessage { get; set; }
    public List<ScanResultEntity> Results { get; set; } = new();
}

public class ScanResultEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ScanId { get; set; }
    public Guid DeviceId { get; set; }
    public int? Port { get; set; }
    public string? Service { get; set; }
    public string? ServiceVersion { get; set; }
    public string RawJson { get; set; } = string.Empty;
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
}

public enum Severity { Informational, Low, Medium, High, Critical }

/// <summary>Where a finding stands. Open and Acknowledged findings count towards the risk score;
/// the other three are closed and do not. Stored as an integer (do not reorder).</summary>
public enum FindingStatus
{
    Open = 0,
    Acknowledged = 1,   // seen and being handled
    AcceptedRisk = 2,   // knowingly left as is (needs a reason)
    Fixed = 3,          // no longer detected, or marked fixed
    FalsePositive = 4,  // the finding does not actually apply (needs a reason)
}

public class VulnerabilityEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DeviceId { get; set; }
    public string? CveId { get; set; }
    public double? CvssScore { get; set; }
    public Severity Severity { get; set; }
    public string Description { get; set; } = string.Empty;
    public string? Evidence { get; set; }
    public string ConfidenceLevel { get; set; } = "Low";
    public string? Remediation { get; set; }
    public DateTime FirstDetectedUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastDetectedUtc { get; set; } = DateTime.UtcNow;

    // Lifecycle (added in 0.5.0; existing databases get these columns from SchemaUpgrader).
    public FindingStatus Status { get; set; } = FindingStatus.Open;
    public string? StatusNote { get; set; }
    public DateTime? StatusChangedUtc { get; set; }
}
