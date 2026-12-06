using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;

namespace NetShield.Infrastructure.Persistence;

public class NetShieldDbContext : DbContext
{
    public NetShieldDbContext(DbContextOptions<NetShieldDbContext> options) : base(options) { }

    public DbSet<NetworkEntity> Networks => Set<NetworkEntity>();
    public DbSet<NetworkAdapterEntity> NetworkAdapters => Set<NetworkAdapterEntity>();
    public DbSet<DeviceEntity> Devices => Set<DeviceEntity>();
    public DbSet<ScanEntity> Scans => Set<ScanEntity>();
    public DbSet<ScanResultEntity> ScanResults => Set<ScanResultEntity>();
    public DbSet<VulnerabilityEntity> Vulnerabilities => Set<VulnerabilityEntity>();
    public DbSet<WifiProfileEntity> WifiProfiles => Set<WifiProfileEntity>();
    public DbSet<WifiAuditEntity> WifiAudits => Set<WifiAuditEntity>();
    public DbSet<PasswordTestDatasetEntity> PasswordTestDatasets => Set<PasswordTestDatasetEntity>();
    public DbSet<PasswordAuditEntity> PasswordAudits => Set<PasswordAuditEntity>();
    public DbSet<SecurityEventEntity> SecurityEvents => Set<SecurityEventEntity>();
    public DbSet<MonitoringConfigurationEntity> MonitoringConfigurations => Set<MonitoringConfigurationEntity>();
    public DbSet<RemediationActionEntity> RemediationActions => Set<RemediationActionEntity>();
    public DbSet<AuditLogEntity> AuditLogs => Set<AuditLogEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<DeviceEntity>().HasIndex(d => new { d.NetworkId, d.IpAddress });
        modelBuilder.Entity<ScanResultEntity>().HasIndex(r => r.DeviceId);
        modelBuilder.Entity<VulnerabilityEntity>().HasIndex(v => v.CveId);
        modelBuilder.Entity<AuditLogEntity>().HasIndex(a => a.TimestampUtc);

        // Explicitly document the "no plaintext password" rule at the model layer:
        // PasswordAuditEntity/PasswordTestDatasetEntity intentionally expose no password/plaintext column.
    }
}
