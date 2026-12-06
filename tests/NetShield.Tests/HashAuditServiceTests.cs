using FluentAssertions;
using NetShield.PasswordLab;
using Xunit;

namespace NetShield.Tests;

public class HashAuditServiceTests
{
    private readonly HashAuditService _sut = new();

    [Theory]
    [InlineData(HashAlgorithmType.Md5)]
    [InlineData(HashAlgorithmType.Sha1)]
    [InlineData(HashAlgorithmType.Sha256)]
    public void A_hash_present_in_the_wordlist_is_correctly_flagged_weak(HashAlgorithmType algorithm)
    {
        var hash = HashAuditService.ComputeHash("password123", algorithm);
        var dataset = new List<PasswordHashEntry> { new("user1", hash, algorithm) };
        var wordlist = new List<string> { "password123", "hunter2" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.WeakCount.Should().Be(1);
        summary.Results.Single().IsWeak.Should().BeTrue();
        summary.Results.Single().MatchedPlaintext.Should().Be("password123");
    }

    [Fact]
    public void A_hash_not_present_in_the_wordlist_is_correctly_flagged_not_weak()
    {
        var hash = HashAuditService.ComputeHash("a-genuinely-strong-passphrase-9f2x", HashAlgorithmType.Sha256);
        var dataset = new List<PasswordHashEntry> { new("user1", hash, HashAlgorithmType.Sha256) };
        var wordlist = new List<string> { "password", "123456" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.WeakCount.Should().Be(0);
        summary.Results.Single().IsWeak.Should().BeFalse();
        summary.Results.Single().MatchedPlaintext.Should().BeNull();
    }

    [Fact]
    public void Hash_comparison_is_case_insensitive()
    {
        var hash = HashAuditService.ComputeHash("password123", HashAlgorithmType.Md5).ToUpperInvariant();
        var dataset = new List<PasswordHashEntry> { new("user1", hash, HashAlgorithmType.Md5) };
        var wordlist = new List<string> { "password123" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.WeakCount.Should().Be(1);
    }

    [Fact]
    public void Multiple_entries_are_each_tested_independently()
    {
        var weakHash = HashAuditService.ComputeHash("123456", HashAlgorithmType.Sha1);
        var strongHash = HashAuditService.ComputeHash("Xk9#mQ2vLp$7Zw", HashAlgorithmType.Sha1);
        var dataset = new List<PasswordHashEntry>
        {
            new("weak_user", weakHash, HashAlgorithmType.Sha1),
            new("strong_user", strongHash, HashAlgorithmType.Sha1),
        };
        var wordlist = new List<string> { "123456", "password" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.TotalTested.Should().Be(2);
        summary.WeakCount.Should().Be(1);
        summary.Results.Single(r => r.Identifier == "weak_user").IsWeak.Should().BeTrue();
        summary.Results.Single(r => r.Identifier == "strong_user").IsWeak.Should().BeFalse();
    }

    [Fact]
    public void Different_hash_algorithms_in_the_same_dataset_are_each_matched_correctly()
    {
        var md5Hash = HashAuditService.ComputeHash("admin", HashAlgorithmType.Md5);
        var sha256Hash = HashAuditService.ComputeHash("admin", HashAlgorithmType.Sha256);
        var dataset = new List<PasswordHashEntry>
        {
            new("user_md5", md5Hash, HashAlgorithmType.Md5),
            new("user_sha256", sha256Hash, HashAlgorithmType.Sha256),
        };
        var wordlist = new List<string> { "admin" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.WeakCount.Should().Be(2);
    }

    [Theory]
    [InlineData("MD5", HashAlgorithmType.Md5)]
    [InlineData("md5", HashAlgorithmType.Md5)]
    [InlineData("SHA1", HashAlgorithmType.Sha1)]
    [InlineData("SHA-1", HashAlgorithmType.Sha1)]
    [InlineData("SHA256", HashAlgorithmType.Sha256)]
    [InlineData("SHA-256", HashAlgorithmType.Sha256)]
    public void TryParseAlgorithm_recognizes_common_spellings(string text, HashAlgorithmType expected)
    {
        HashAuditService.TryParseAlgorithm(text, out var result).Should().BeTrue();
        result.Should().Be(expected);
    }

    [Theory]
    [InlineData("bcrypt")]
    [InlineData("scrypt")]
    [InlineData("argon2")]
    [InlineData("")]
    public void TryParseAlgorithm_rejects_unsupported_or_unrecognized_algorithms(string text)
    {
        // These are explicitly out of scope — salted/adaptive algorithms
        // can't be tested by this dictionary-comparison approach, so
        // mis-parsing one of these as a supported type would silently
        // produce a meaningless "not weak" result instead of an honest
        // "can't test this" rejection.
        HashAuditService.TryParseAlgorithm(text, out _).Should().BeFalse();
    }

    [Fact]
    public void Dataset_larger_than_the_limit_is_truncated_and_flagged()
    {
        var oversized = Enumerable.Range(0, HashAuditService.MaxDatasetSize + 10)
            .Select(i => new PasswordHashEntry($"user{i}", HashAuditService.ComputeHash("x", HashAlgorithmType.Md5), HashAlgorithmType.Md5))
            .ToList();

        var summary = _sut.RunAudit(oversized, new List<string> { "x" });

        summary.DatasetTruncated.Should().BeTrue();
        summary.TotalTested.Should().Be(HashAuditService.MaxDatasetSize);
    }

    [Fact]
    public void Empty_dataset_produces_an_empty_summary_without_error()
    {
        var summary = _sut.RunAudit(new List<PasswordHashEntry>(), new List<string> { "password" });

        summary.TotalTested.Should().Be(0);
        summary.WeakCount.Should().Be(0);
        summary.Results.Should().BeEmpty();
    }

    [Fact]
    public void A_wordlist_with_duplicate_entries_does_not_crash_the_audit()
    {
        // Regression: ToDictionary threw on the first duplicate wordlist line.
        var hash = HashAuditService.ComputeHash("password123", HashAlgorithmType.Sha1);
        var dataset = new List<PasswordHashEntry> { new("user1", hash, HashAlgorithmType.Sha1) };
        var wordlist = new List<string> { "password123", "hunter2", "password123", "hunter2", "password123" };

        var summary = _sut.RunAudit(dataset, wordlist);

        summary.WeakCount.Should().Be(1);
        summary.Results.Single().MatchedPlaintext.Should().Be("password123");
    }
}
