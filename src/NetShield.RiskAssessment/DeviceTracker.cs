namespace NetShield.RiskAssessment;

public record TrackerResult(List<string> NewIps, List<string> MissingIps, List<string> ReturnedIps);

/// <summary>
/// Decides which devices are genuinely new, genuinely gone, or back again, across
/// successive monitoring checks. A device is only declared missing after
/// <c>missesBeforeMissing</c> consecutive checks without a response: phones and IoT
/// devices routinely sleep through a single scan, and reporting every one-off miss as
/// "device gone" (the old behaviour) buried real events in noise. A device that was
/// declared missing and then answers again is reported as <em>returned</em>, not as a
/// brand-new device.
/// Pure and side-effect free so it can be unit tested without timers or a database.
/// </summary>
public sealed class DeviceTracker
{
    private readonly int _missesBeforeMissing;
    private readonly HashSet<string> _present = new(StringComparer.Ordinal);
    private readonly HashSet<string> _declaredMissing = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _consecutiveMisses = new(StringComparer.Ordinal);

    public DeviceTracker(int missesBeforeMissing = 2)
    {
        _missesBeforeMissing = Math.Max(1, missesBeforeMissing);
    }

    /// <summary>The first check only establishes the baseline: nothing is "new" yet.</summary>
    public void Seed(IEnumerable<string> ips)
    {
        _present.Clear();
        _declaredMissing.Clear();
        _consecutiveMisses.Clear();
        foreach (var ip in ips) _present.Add(ip);
    }

    public TrackerResult Update(IReadOnlySet<string> currentIps)
    {
        var newIps = new List<string>();
        var returned = new List<string>();
        var missing = new List<string>();

        foreach (var ip in currentIps.OrderBy(i => i, StringComparer.Ordinal))
        {
            if (_declaredMissing.Remove(ip)) returned.Add(ip);
            else if (!_present.Contains(ip)) newIps.Add(ip);

            _present.Add(ip);
            _consecutiveMisses.Remove(ip);
        }

        foreach (var ip in _present.Where(p => !currentIps.Contains(p)).OrderBy(i => i, StringComparer.Ordinal).ToList())
        {
            var misses = _consecutiveMisses.GetValueOrDefault(ip) + 1;
            if (misses >= _missesBeforeMissing)
            {
                _present.Remove(ip);
                _consecutiveMisses.Remove(ip);
                _declaredMissing.Add(ip);
                missing.Add(ip);
            }
            else
            {
                _consecutiveMisses[ip] = misses;
            }
        }

        return new TrackerResult(newIps, missing, returned);
    }
}
