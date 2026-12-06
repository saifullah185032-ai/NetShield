using Microsoft.EntityFrameworkCore;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;

namespace NetShield.ScanOrchestration;

public interface IScanOrchestrationService
{
    /// <param name="onStatus">Called after every status check of the engine job (about once a second) with the tool's real progress, so a screen can show it.</param>
    Task<Guid> RunDiscoveryScanAsync(Guid networkId, string targetRange, CancellationToken ct, Action<PythonJobStatus>? onStatus = null);

    /// Finds an existing NetworkEntity for the given subnet, or creates one.
    /// Both the API and the Desktop app need this — a scan has to belong to
    /// some NetworkEntity, but neither host had anywhere that created one.
    Task<Guid> GetOrCreateNetworkAsync(string subnetCidr, string? ssid, CancellationToken ct);
}

public class ScanOrchestrationService : IScanOrchestrationService
{
    private readonly IPythonEngineService _pythonEngine;
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly IScanOptionsProvider? _optionsProvider;

    // No external logging dependency here on purpose: this service's only
    // consumers (API, Desktop) each already have their own full logging
    // setup (Serilog) for everything else; a scan failure here is captured
    // in scan.ErrorMessage and shown directly to the user, which is what
    // actually matters for this flow. Keeps this project's dependency
    // surface minimal.
    public ScanOrchestrationService(IPythonEngineService pythonEngine,
        IDbContextFactory<NetShieldDbContext> dbFactory, IScanOptionsProvider? optionsProvider = null)
    {
        _pythonEngine = pythonEngine;
        _dbFactory = dbFactory;
        _optionsProvider = optionsProvider;
    }

    public async Task<Guid> GetOrCreateNetworkAsync(string subnetCidr, string? ssid, CancellationToken ct)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var existing = await db.Networks.FirstOrDefaultAsync(n => n.Subnet == subnetCidr, ct);
        if (existing != null)
        {
            existing.LastSeenUtc = DateTime.UtcNow;
            if (ssid != null) existing.Ssid = ssid;
            await db.SaveChangesAsync(ct);
            return existing.Id;
        }

        var network = new NetworkEntity { Subnet = subnetCidr, Ssid = ssid };
        db.Networks.Add(network);
        await db.SaveChangesAsync(ct);
        return network.Id;
    }

    public async Task<Guid> RunDiscoveryScanAsync(Guid networkId, string targetRange, CancellationToken ct, Action<PythonJobStatus>? onStatus = null)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        var scan = new ScanEntity
        {
            NetworkId = networkId,
            Type = ScanType.Discovery,
            Status = ScanStatus.Pending,
        };
        db.Scans.Add(scan);
        await db.SaveChangesAsync(ct);

        if (!await _pythonEngine.IsHealthyAsync(ct))
        {
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = "Python engine is not reachable. Start it with: " +
                                 "uvicorn main:app --port 8765 (from the python-engine folder).";
            scan.CompletedUtc = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
            return scan.Id;
        }

        try
        {
            var parameters = new Dictionary<string, object> { ["targetRange"] = targetRange };
            if (_optionsProvider is not null)
            {
                var options = await _optionsProvider.GetAsync();
                parameters["intensity"] = options.Intensity;
                if (options.Exclude is { Count: > 0 }) parameters["exclude"] = options.Exclude.ToList();
            }

            var job = await _pythonEngine.SubmitJobAsync(new PythonJobRequest(PythonJobType.Discovery, parameters), ct);

            scan.PythonJobId = job.JobId;
            scan.Status = ScanStatus.Running;
            await db.SaveChangesAsync(ct);

            PythonJobStatus status;
            do
            {
                await Task.Delay(1000, ct);
                status = await _pythonEngine.GetJobStatusAsync(job.JobId, ct);
                onStatus?.Invoke(status);
            } while (status.Status is "pending" or "running");

            if (status.Status != "completed")
            {
                scan.Status = status.Status == "cancelled" ? ScanStatus.Cancelled : ScanStatus.Failed;
                scan.ErrorMessage = status.Error ?? $"Python job ended with status '{status.Status}'.";
                scan.CompletedUtc = DateTime.UtcNow;
                await db.SaveChangesAsync(ct);
                return scan.Id;
            }

            var result = await _pythonEngine.GetJobResultAsync<DiscoveryResultEnvelope>(job.JobId, ct);
            if (result?.Devices is null)
            {
                scan.Status = ScanStatus.Failed;
                scan.ErrorMessage = "Python job completed but returned no parseable result.";
                scan.CompletedUtc = DateTime.UtcNow;
                await db.SaveChangesAsync(ct);
                return scan.Id;
            }

            await PersistDiscoveredDevicesAsync(db, networkId, scan, result.Devices, ct);

            scan.Status = ScanStatus.Completed;
            scan.CompletedUtc = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The person pressed Cancel: stop the Nmap job in the engine too (otherwise it keeps running unseen), and record the scan as cancelled.
            if (!string.IsNullOrEmpty(scan.PythonJobId))
            {
                try { await _pythonEngine.CancelJobAsync(scan.PythonJobId, CancellationToken.None); }
                catch (Exception) { /* the engine may already be gone; the scan is recorded as cancelled either way */ }
            }
            scan.Status = ScanStatus.Cancelled;
            scan.ErrorMessage = "Cancelled by the user.";
            scan.CompletedUtc = DateTime.UtcNow;
            await db.SaveChangesAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = ex.Message;
            scan.CompletedUtc = DateTime.UtcNow;
            await db.SaveChangesAsync(ct);
        }

        return scan.Id;
    }

    private static async Task PersistDiscoveredDevicesAsync(
        NetShieldDbContext db, Guid networkId, ScanEntity scan, List<DiscoveredDeviceDto> discovered, CancellationToken ct)
    {
        foreach (var d in discovered)
        {
            // Identity: the MAC address when there is one (an address can change under DHCP, a MAC does not), then
            // the IP. An IP match whose stored MAC differs from the scanned one is a DIFFERENT device that was
            // handed the same address, not the same device.
            DeviceEntity? device = null;
            if (!string.IsNullOrWhiteSpace(d.MacAddress))
                device = await db.Devices.FirstOrDefaultAsync(
                    dev => dev.NetworkId == networkId && dev.MacAddress == d.MacAddress, ct);
            if (device is null)
            {
                device = await db.Devices.FirstOrDefaultAsync(
                    dev => dev.NetworkId == networkId && dev.IpAddress == d.IpAddress, ct);
                if (device is not null && !string.IsNullOrWhiteSpace(device.MacAddress) &&
                    !string.IsNullOrWhiteSpace(d.MacAddress) &&
                    !string.Equals(device.MacAddress, d.MacAddress, StringComparison.OrdinalIgnoreCase))
                    device = null;
            }

            if (device is null)
            {
                device = new DeviceEntity
                {
                    NetworkId = networkId,
                    IpAddress = d.IpAddress,
                    MacAddress = d.MacAddress,
                    Hostname = d.Hostname,
                    Manufacturer = d.Manufacturer,
                    IsOnline = true,
                };
                db.Devices.Add(device);
            }
            else
            {
                device.IpAddress = d.IpAddress; // the device may have moved to a new address
                device.MacAddress = d.MacAddress ?? device.MacAddress;
                device.Hostname = d.Hostname ?? device.Hostname;
                device.Manufacturer = d.Manufacturer ?? device.Manufacturer;
                device.IsOnline = true;
                device.LastSeenUtc = DateTime.UtcNow;
            }

            await db.SaveChangesAsync(ct); // ensure device.Id is assigned before child rows

            // Nmap does not report this machine's own MAC; the OS does.
            if (string.IsNullOrWhiteSpace(device.MacAddress))
                device.MacAddress = LocalAdapterLookup.TryGetOwnMac(d.IpAddress);

            // No vendor can be looked up for a randomized (private) MAC; say so instead of leaving it blank.
            if (string.IsNullOrWhiteSpace(device.Manufacturer) && LocalAdapterLookup.IsLocallyAdministered(device.MacAddress))
                device.Manufacturer = LocalAdapterLookup.RandomizedMacLabel;

            // Nmap reports no vendor for this PC's own MAC (not seen over ARP); its prefix table can supply it.
            if (string.IsNullOrWhiteSpace(device.Manufacturer))
                device.Manufacturer = OuiLookup.TryGetVendor(device.MacAddress);

            // The device's raw JSON is stored once (on its first row) instead of
            // being copied onto every port row.
            var rawJson = System.Text.Json.JsonSerializer.Serialize(d);
            var isFirstRow = true;
            foreach (var port in d.OpenPorts)
            {
                db.ScanResults.Add(new ScanResultEntity
                {
                    ScanId = scan.Id,
                    DeviceId = device.Id,
                    Port = port,
                    Service = d.Services.GetValueOrDefault(port),
                    RawJson = isFirstRow ? rawJson : string.Empty,
                });
                isFirstRow = false;
            }

            // A host that answered but has no open ports (many phones and IoT
            // devices) still needs a row in this scan, or every screen that
            // derives its device list from ScanResults would never see it.
            // Port is nullable; consumers count/filter on Port.HasValue.
            if (d.OpenPorts.Count == 0)
            {
                db.ScanResults.Add(new ScanResultEntity
                {
                    ScanId = scan.Id,
                    DeviceId = device.Id,
                    Port = null,
                    RawJson = rawJson,
                });
            }
        }

        // Devices on this network that did not answer this time are now offline.
        var seenIps = discovered.Select(x => x.IpAddress).ToHashSet();
        var notSeen = await db.Devices
            .Where(dev => dev.NetworkId == networkId && dev.IsOnline && !seenIps.Contains(dev.IpAddress))
            .ToListAsync(ct);
        foreach (var gone in notSeen) gone.IsOnline = false;

        await db.SaveChangesAsync(ct);
    }

    private record DiscoveryResultEnvelope(List<DiscoveredDeviceDto> Devices);
}
