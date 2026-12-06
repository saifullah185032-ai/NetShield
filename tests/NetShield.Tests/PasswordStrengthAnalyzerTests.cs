using FluentAssertions;
using NetShield.PasswordLab;
using Xunit;

namespace NetShield.Tests;

public class PasswordStrengthAnalyzerTests
{
    [Fact]
    public void Empty_password_is_scored_zero_and_very_weak()
    {
        var result = PasswordStrengthAnalyzer.Analyze("");

        result.Score.Should().Be(0);
        result.Rating.Should().Be(StrengthRating.VeryWeak);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("123456")]
    [InlineData("qwerty")]
    public void Well_known_common_passwords_are_always_capped_very_weak(string commonPassword)
    {
        var result = PasswordStrengthAnalyzer.Analyze(commonPassword);

        // Even though "password" has 8 characters and mixed-looking length,
        // it must never score as anything but very weak — the common-password
        // check is a hard cap, not just a deduction.
        result.Score.Should().BeLessOrEqualTo(5);
        result.Weaknesses.Should().Contain(w => w.Contains("commonly used"));
    }

    [Fact]
    public void Short_single_charset_password_is_flagged_for_both_length_and_diversity()
    {
        var result = PasswordStrengthAnalyzer.Analyze("abcdef");

        result.Weaknesses.Should().Contain(w => w.Contains("characters"));
        result.Weaknesses.Should().Contain(w => w.Contains("one character type"));
        result.Rating.Should().BeOneOf(StrengthRating.VeryWeak, StrengthRating.Weak);
    }

    [Fact]
    public void Long_mixed_charset_password_scores_strong_or_better()
    {
        var result = PasswordStrengthAnalyzer.Analyze("Tr0ub4dor&3xtraLength!2026");

        result.Rating.Should().BeOneOf(StrengthRating.Strong, StrengthRating.VeryStrong);
        result.Weaknesses.Should().BeEmpty();
    }

    [Theory]
    [InlineData("abcd1234")]   // sequential letters + sequential digits
    [InlineData("4321zyxw")]   // reversed sequential run
    public void Sequential_patterns_are_detected(string password)
    {
        var result = PasswordStrengthAnalyzer.Analyze(password);

        result.Weaknesses.Should().Contain(w => w.Contains("sequential"));
    }

    [Fact]
    public void Repeated_character_runs_are_detected()
    {
        var result = PasswordStrengthAnalyzer.Analyze("aaa12345XY");

        result.Weaknesses.Should().Contain(w => w.Contains("repeated character"));
    }

    [Fact]
    public void Entropy_increases_with_length_for_the_same_charset()
    {
        var shorter = PasswordStrengthAnalyzer.Analyze("Ab3!Ab3!");
        var longer = PasswordStrengthAnalyzer.Analyze("Ab3!Ab3!Ab3!Ab3!");

        longer.EstimatedEntropyBits.Should().BeGreaterThan(shorter.EstimatedEntropyBits);
    }

    [Fact]
    public void A_strong_password_still_gets_at_least_one_recommendation_or_confirmation()
    {
        // Recommendations list should never be empty — either there's
        // something to improve, or an explicit confirmation is given.
        var result = PasswordStrengthAnalyzer.Analyze("Tr0ub4dor&3xtraLength!2026");

        result.Recommendations.Should().NotBeEmpty();
    }
}
