namespace NetShield.Application;

/// <summary>One running operation. Dispose it when the operation ends (success or failure).</summary>
public interface IActivityHandle : IDisposable
{
    /// <summary>A short, truthful status line and, only when it is really known, the completed fraction (0 to 1).</summary>
    void Report(string detail, double? fraction = null);

    /// <summary>Record how the operation ended, in one true sentence (for example "6 device(s) found"). The console then shows COMPLETED, or FAILED when
    /// <paramref name="success"/> is false. An operation that is disposed without calling this is shown as FINISHED: it ended, and nothing claims it succeeded.</summary>
    void Complete(string summary, bool success = true) { }

    /// <summary>The person stopped the operation. The console shows CANCELLED (not COMPLETED, not FAILED).</summary>
    void Cancelled(string summary) { }
}

/// <summary>Lets any long-running operation announce itself, so the window can always show that something is running.</summary>
public interface IActivityTracker
{
    /// <param name="name">What is running, e.g. "Network Discovery".</param>
    /// <param name="target">What it is running on, e.g. the subnet.</param>
    /// <param name="description">One plain sentence on what the tool is really doing right now.</param>
    /// <param name="historyKey">Runs with the same key share a learned typical duration.</param>
    /// <param name="knownDuration">Use when the duration is known in advance (a timed capture).</param>
    IActivityHandle Begin(string name, string? target = null, string? description = null, string? historyKey = null, TimeSpan? knownDuration = null);
}

public sealed class NullActivityTracker : IActivityTracker
{
    public static readonly NullActivityTracker Instance = new();

    private sealed class NullHandle : IActivityHandle
    {
        public void Report(string detail, double? fraction = null) { }
        public void Dispose() { }
    }

    public IActivityHandle Begin(string name, string? target = null, string? description = null, string? historyKey = null, TimeSpan? knownDuration = null) => new NullHandle();
}

/// <summary>The arithmetic behind the activity bar. Estimates come only from this machine's own past runs (or a known duration);
/// there is no invented progress: with no estimate the bar says so and shows only elapsed time.</summary>
public static class ActivityMath
{
    public const int HistorySize = 5;

    /// <summary>A known duration wins; otherwise the median of the last runs; otherwise null (no estimate).</summary>
    public static TimeSpan? Estimate(IReadOnlyList<double>? historySeconds, TimeSpan? known)
    {
        if (known is { } k && k > TimeSpan.Zero) return k;
        if (historySeconds is null || historySeconds.Count == 0) return null;

        var sorted = historySeconds.Where(s => s > 0).OrderBy(s => s).ToList();
        if (sorted.Count == 0) return null;
        var middle = sorted.Count / 2;
        var median = sorted.Count % 2 == 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
        return TimeSpan.FromSeconds(median);
    }

    /// <summary>The newest runs, at most <see cref="HistorySize"/>. Runs shorter than 2 seconds are not worth learning from.</summary>
    public static List<double> AddToHistory(IReadOnlyList<double>? existing, double seconds)
    {
        var list = existing?.ToList() ?? new List<double>();
        if (seconds >= 2) list.Add(Math.Round(seconds, 1));
        return list.Skip(Math.Max(0, list.Count - HistorySize)).ToList();
    }

    /// <summary>Progress as 0 to 0.95, or null when there is no estimate or the run has taken clearly longer than usual
    /// (then the bar goes indeterminate rather than sitting at 95% pretending).</summary>
    public static double? Fraction(TimeSpan elapsed, TimeSpan? estimate)
    {
        if (estimate is not { } e || e <= TimeSpan.Zero) return null;
        var ratio = elapsed.TotalSeconds / e.TotalSeconds;
        return ratio > 1.25 ? null : Math.Min(0.95, ratio);
    }

    public static bool IsOverEstimate(TimeSpan elapsed, TimeSpan? estimate) =>
        estimate is { } e && elapsed.TotalSeconds > e.TotalSeconds * 1.25 + 3;

    public static string FormatDuration(TimeSpan t) =>
        t.TotalHours >= 1 ? $"{(int)t.TotalHours}:{t.Minutes:00}:{t.Seconds:00}" : $"{(int)t.TotalMinutes}:{t.Seconds:00}";

    public static string Timing(TimeSpan elapsed, TimeSpan? estimate)
    {
        var text = $"{FormatDuration(elapsed)} elapsed";
        if (estimate is { } e) text += $" · usually about {FormatDuration(e)}";
        if (IsOverEstimate(elapsed, estimate)) text += " · taking longer than usual";
        return text;
    }
}

/// <summary>Short, true statements shown while waiting. They are about the product and basic security, never about progress.</summary>
public static class ActivityTips
{
    public static readonly string[] All =
    {
        "A port marked \"filtered\" means a firewall dropped the probe. NetShield does not count it as open.",
        "\"tcpwrapped\" means something answered and hung up at once: the service behind it could not be identified.",
        "Phones use randomized MAC addresses on purpose, so no manufacturer can be looked up for them.",
        "Only open and acknowledged findings count towards the risk score.",
        "A keyword-only CVE match is a lead to verify, not a confirmed vulnerability, so it is not scored.",
        "An exact CPE match (product and version) is much stronger evidence than a keyword match.",
        "SMBv1 should be off everywhere: EternalBlue-class attacks target it.",
        "NetShield refuses to scan public addresses: only private networks, never larger than a /16.",
        "Everything NetShield does is recorded in the audit log.",
        "Traffic capture records metadata only (addresses, protocols, sizes), never the content of packets.",
        "Intel AMT on port 16992 gives control of a PC below the operating system: patch it or turn it off.",
        "Run a scan again after a fix and use Scan Comparison to prove the change worked.",
    };

    public static string At(int index) => All[((index % All.Length) + All.Length) % All.Length];
}
