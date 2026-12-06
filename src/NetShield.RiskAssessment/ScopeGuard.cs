using System.Globalization;

namespace NetShield.RiskAssessment;

/// <summary>An IPv4 address or CIDR block as an inclusive numeric range.</summary>
public readonly record struct Ipv4Range(uint Start, uint End)
{
    public ulong Size => (ulong)End - Start + 1;

    public bool Contains(Ipv4Range other) => other.Start >= Start && other.End <= End;

    /// <summary>
    /// Strict parser for "a.b.c.d" or "a.b.c.d/nn". Parsed by hand on purpose:
    /// System.Net's parsers also accept shortened forms ("1.2"), IPv6 and
    /// non-ASCII digits, none of which should ever reach a scan. Host bits are
    /// normalized away (192.168.1.77/24 → 192.168.1.0/24), matching the engine.
    /// </summary>
    public static bool TryParse(string? text, out Ipv4Range range)
    {
        range = default;
        if (string.IsNullOrWhiteSpace(text)) return false;

        var value = text.Trim();
        var slash = value.IndexOf('/');
        var addressPart = slash < 0 ? value : value[..slash];
        var prefix = 32;

        if (slash >= 0)
        {
            var prefixPart = value[(slash + 1)..];
            if (prefixPart.Length is 0 or > 2 || !prefixPart.All(char.IsAsciiDigit)) return false;
            prefix = int.Parse(prefixPart, CultureInfo.InvariantCulture);
            if (prefix > 32) return false;
        }

        var octets = addressPart.Split('.');
        if (octets.Length != 4) return false;

        uint address = 0;
        foreach (var octet in octets)
        {
            if (octet.Length is 0 or > 3 || !octet.All(char.IsAsciiDigit)) return false;
            var number = int.Parse(octet, CultureInfo.InvariantCulture);
            if (number > 255) return false;
            address = (address << 8) | (uint)number;
        }

        // A shift by 32 is a no-op in C#, so /0 needs its own case.
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var start = address & mask;
        range = new Ipv4Range(start, start | ~mask);
        return true;
    }
}

public readonly record struct ScopeDecision(bool Allowed, string? Reason);

/// <summary>
/// The one place that decides whether a target may be scanned. Every scan
/// entry point (Network Discovery, Port Scanner, Device Monitoring, the
/// Ethical Hacking Lab) calls this, so the Configuration screen's authorized
/// ranges are enforced everywhere rather than in two of five places.
///
/// Rules, in order: valid IPv4/CIDR → private/link-local space only → no
/// larger than a /16 → if authorized ranges are configured, the target must
/// sit entirely inside one of them (real CIDR containment, not string
/// equality). The Python engine repeats the first three as a second,
/// independent check.
/// </summary>
public class ScopeGuard
{
    public const int MinPrefixLength = 16;
    private const ulong MaxAddresses = 1UL << (32 - MinPrefixLength);

    private static readonly Ipv4Range[] PrivateSpace =
        new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16" }
            .Select(c => { Ipv4Range.TryParse(c, out var r); return r; })
            .ToArray();

    private readonly SettingsService _settings;
    public ScopeGuard(SettingsService settings)
    {
        _settings = settings;
    }

    public async Task<ScopeDecision> CheckAsync(string? target)
    {
        var settings = await _settings.LoadAsync();
        return Evaluate(target, settings.AuthorizedIpRanges);
    }

    /// <summary>Pure and synchronous so it can be unit-tested directly.</summary>
    public static ScopeDecision Evaluate(string? target, IReadOnlyCollection<string> authorizedRanges)
    {
        if (!Ipv4Range.TryParse(target, out var range))
            return Deny($"'{target}' is not a valid IPv4 address or CIDR range (example: 192.168.1.0/24).");

        if (!PrivateSpace.Any(p => p.Contains(range)))
            return Deny($"'{target}' is outside private/link-local address space. NetShield only scans private networks.");

        if (range.Size > MaxAddresses)
            return Deny($"'{target}' covers {range.Size:N0} addresses; the largest range allowed per scan is a /{MinPrefixLength}. " +
                        "Narrow it (for example 192.168.1.0/24).");

        if (authorizedRanges.Count > 0)
        {
            var authorized = authorizedRanges
                .Select(r => Ipv4Range.TryParse(r, out var parsed) ? (Ipv4Range?)parsed : null)
                .Where(r => r.HasValue)
                .Select(r => r!.Value)
                .ToList();

            if (!authorized.Any(a => a.Contains(range)))
                return Deny($"'{target}' is not inside any authorized range on the Configuration screen. " +
                            "Add it there (or a range that contains it), or clear the list to allow any private subnet.");
        }

        return new ScopeDecision(true, null);
    }

    private static ScopeDecision Deny(string reason) => new(false, reason);
}
