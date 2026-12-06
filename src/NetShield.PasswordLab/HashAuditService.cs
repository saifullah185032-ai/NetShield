using System.Security.Cryptography;
using System.Text;

namespace NetShield.PasswordLab;

public enum HashAlgorithmType { Md5, Sha1, Sha256 }

/// <summary>One entry from a user-supplied test dataset — an identifier
/// (e.g. a test username) paired with a hash to audit against the
/// wordlist. This is for authorized testing with synthetic/test data, as
/// scoped in the original spec ("authorized password security exercises
/// using user-provided test data" / "synthetic password hashes").</summary>
public record PasswordHashEntry(string Identifier, string Hash, HashAlgorithmType Algorithm);

/// <summary>
/// The result handed back to the caller. MatchedPlaintext is populated
/// here — the live UI needs to show the analyst which word matched for
/// the audit to be useful at all — but the caller (the ViewModel) must
/// never persist this field to the database, Audit Logs, Security
/// Events, or any export. Only IsWeak and the metadata fields are safe
/// to persist/export; see HashAuditViewModel for where that line is drawn.
/// </summary>
public record HashAuditResult(string Identifier, HashAlgorithmType Algorithm, bool IsWeak, string? MatchedPlaintext);

public record HashAuditSummary(
    List<HashAuditResult> Results,
    int TotalTested,
    int WeakCount,
    bool WordlistTruncated,
    bool DatasetTruncated);

/// <summary>
/// Dictionary-based hash comparison — NOT a general-purpose cracking
/// engine. Only plain, unsalted MD5/SHA1/SHA256 are supported (matching
/// a wordlist entry's hash to the target hash directly); salted hashes
/// and adaptive algorithms (bcrypt, scrypt, Argon2, PBKDF2) are not
/// supported and are explicitly out of scope — this is stated here
/// rather than silently producing wrong/misleading "not weak" results
/// for hash types this can't actually test.
/// </summary>
public class HashAuditService
{
    public const int MaxDatasetSize = 1000;
    public const int MaxWordlistSize = 100_000;

    public HashAuditSummary RunAudit(
        List<PasswordHashEntry> dataset, List<string> wordlist, CancellationToken ct = default)
    {
        var datasetTruncated = dataset.Count > MaxDatasetSize;
        var wordlistTruncated = wordlist.Count > MaxWordlistSize;
        var boundedDataset = dataset.Take(MaxDatasetSize).ToList();
        var boundedWordlist = wordlist.Take(MaxWordlistSize).ToList();

        // Pre-hash the wordlist once per algorithm actually present in the
        // dataset, rather than re-hashing every wordlist entry for every
        // dataset entry — meaningfully faster for a large dataset.
        var neededAlgorithms = boundedDataset.Select(d => d.Algorithm).Distinct().ToList();
        var hashedWordlists = neededAlgorithms.ToDictionary(
            alg => alg,
            alg => BuildLookup(boundedWordlist, alg));

        var results = new List<HashAuditResult>();
        foreach (var entry in boundedDataset)
        {
            ct.ThrowIfCancellationRequested();
            var lookup = hashedWordlists[entry.Algorithm];
            var isMatch = lookup.TryGetValue(entry.Hash.Trim(), out var plaintext);
            results.Add(new HashAuditResult(entry.Identifier, entry.Algorithm, isMatch, isMatch ? plaintext : null));
        }

        return new HashAuditSummary(
            results, results.Count, results.Count(r => r.IsWeak), wordlistTruncated, datasetTruncated);
    }

    public static string ComputeHash(string input, HashAlgorithmType algorithm)
    {
        var bytes = Encoding.UTF8.GetBytes(input);
        byte[] hash = algorithm switch
        {
            HashAlgorithmType.Md5 => MD5.HashData(bytes),
            HashAlgorithmType.Sha1 => SHA1.HashData(bytes),
            HashAlgorithmType.Sha256 => SHA256.HashData(bytes),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static bool TryParseAlgorithm(string text, out HashAlgorithmType algorithm)
    {
        switch (text.Trim().ToUpperInvariant())
        {
            case "MD5": algorithm = HashAlgorithmType.Md5; return true;
            case "SHA1": case "SHA-1": algorithm = HashAlgorithmType.Sha1; return true;
            case "SHA256": case "SHA-256": algorithm = HashAlgorithmType.Sha256; return true;
            default: algorithm = default; return false;
        }
    }

    // A small, well-known built-in wordlist — the same scale/purpose as
    // the common-password list in PasswordStrengthAnalyzer: a local
    // reference set, not a cracking tool's wordlist. A user can supply
    // their own, larger test wordlist file instead.
    public static readonly string[] BuiltInWordlist =
    {
        "123456", "password", "123456789", "12345678", "12345", "qwerty",
        "abc123", "password1", "111111", "123123", "admin", "letmein",
        "welcome", "monkey", "dragon", "football", "iloveyou", "master",
        "sunshine", "princess", "qwertyuiop", "000000", "1q2w3e4r", "trustno1",
        "baseball", "shadow", "superman", "michael", "jennifer", "hunter",
        "summer", "winter", "test", "guest", "changeme", "default",
    };

    /// <summary>
    /// Hash → plaintext lookup. TryAdd (first word wins) instead of ToDictionary:
    /// real wordlists routinely contain duplicate lines, and ToDictionary
    /// throws ArgumentException on the first duplicate key, which crashed the
    /// whole audit.
    /// </summary>
    private static Dictionary<string, string> BuildLookup(List<string> words, HashAlgorithmType algorithm)
    {
        var lookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var word in words)
            lookup.TryAdd(ComputeHash(word, algorithm), word);
        return lookup;
    }
}
