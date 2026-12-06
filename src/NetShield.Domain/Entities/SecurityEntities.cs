namespace NetShield.Domain.Entities;

public class WifiProfileEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Ssid { get; set; } = string.Empty;
    public string AuthType { get; set; } = string.Empty;
    // Plaintext key is never persisted. Retrieval is a live, confirmed, in-memory-only operation.
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
}

public class WifiAuditEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid NetworkId { get; set; }
    public string Ssid { get; set; } = string.Empty;
    public string Encryption { get; set; } = string.Empty;
    public int SignalStrengthPercent { get; set; }
    public bool WpsEnabled { get; set; }
    public List<string> Findings { get; set; } = new();
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
}

// Stores only hashes + results, never plaintext passwords.
public class PasswordTestDatasetEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string HashFormat { get; set; } = string.Empty; // e.g. "bcrypt", "sha256"
    public int EntryCount { get; set; }
    public DateTime ImportedUtc { get; set; } = DateTime.UtcNow;
}

public class PasswordAuditEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DatasetId { get; set; }
    public int TotalTested { get; set; }
    public int WeakMatches { get; set; }
    public double AverageEntropyBits { get; set; }
    public string PolicySummary { get; set; } = string.Empty;
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedUtc { get; set; }
}

public class SecurityEventEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string EventType { get; set; } = string.Empty;
    public Severity Severity { get; set; }
    public string Description { get; set; } = string.Empty;
    public Guid? RelatedDeviceId { get; set; }
    public DateTime OccurredUtc { get; set; } = DateTime.UtcNow;
}

public class MonitoringConfigurationEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid NetworkId { get; set; }
    public int IntervalMinutes { get; set; } = 15;
    public bool IsActive { get; set; }
    public DateTime? LastRunUtc { get; set; }
}

public class RemediationActionEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid VulnerabilityId { get; set; }
    public string Action { get; set; } = string.Empty;
    public bool Verified { get; set; }
    public DateTime? VerifiedUtc { get; set; }
}

public class AuditLogEntity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string UserId { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string? Details { get; set; }
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}
