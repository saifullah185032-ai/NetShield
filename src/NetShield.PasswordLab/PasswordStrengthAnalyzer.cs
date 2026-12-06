using System.Text.RegularExpressions;

namespace NetShield.PasswordLab;

public enum StrengthRating { VeryWeak, Weak, Fair, Strong, VeryStrong }

public record PasswordStrengthResult(
    int Score,                  // 0-100
    StrengthRating Rating,
    double EstimatedEntropyBits,
    List<string> Weaknesses,
    List<string> Recommendations);

/// <summary>
/// Pure, in-memory password strength analysis. Never logs, stores, or
/// transmits the password; the caller owns the string's lifetime. This is
/// analysis only — no hashing, matching, or cracking happens here (that's
/// the separate, consent-gated Offline Password Audit feature, not yet built).
/// </summary>
public static class PasswordStrengthAnalyzer
{
    // A small, well-known set of extremely common passwords used purely as
    // a local "did you pick something trivially guessable" check — the same
    // kind of list every password-strength meter (browsers, password
    // managers) ships with. Not a cracking wordlist; far too small and
    // well-known publicly for that purpose.
    private static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "123456", "password", "123456789", "12345678", "12345", "qwerty",
        "abc123", "password1", "111111", "123123", "admin", "letmein",
        "welcome", "monkey", "dragon", "football", "iloveyou", "master",
        "sunshine", "princess", "qwertyuiop", "000000", "1q2w3e4r", "trustno1"
    };

    public static PasswordStrengthResult Analyze(string password)
    {
        var weaknesses = new List<string>();
        var recommendations = new List<string>();

        if (string.IsNullOrEmpty(password))
        {
            return new PasswordStrengthResult(0, StrengthRating.VeryWeak, 0,
                new List<string> { "No password entered." },
                new List<string> { "Enter a password to analyze." });
        }

        var length = password.Length;
        var hasLower = password.Any(char.IsLower);
        var hasUpper = password.Any(char.IsUpper);
        var hasDigit = password.Any(char.IsDigit);
        var hasSymbol = password.Any(c => !char.IsLetterOrDigit(c));

        var charsetSize = 0;
        if (hasLower) charsetSize += 26;
        if (hasUpper) charsetSize += 26;
        if (hasDigit) charsetSize += 10;
        if (hasSymbol) charsetSize += 33;
        if (charsetSize == 0) charsetSize = 1;

        var entropyBits = length * Math.Log2(charsetSize);

        var diversityCount = new[] { hasLower, hasUpper, hasDigit, hasSymbol }.Count(x => x);

        if (length < 8)
        {
            weaknesses.Add($"Only {length} characters — shorter than the recommended minimum of 12.");
            recommendations.Add("Use at least 12 characters; length matters more than complexity.");
        }
        else if (length < 12)
        {
            weaknesses.Add($"{length} characters is workable but under the recommended 12+.");
            recommendations.Add("Consider extending to 12+ characters for stronger resistance to offline guessing.");
        }

        if (diversityCount <= 1)
        {
            weaknesses.Add("Uses only one character type (e.g. all lowercase letters or all digits).");
            recommendations.Add("Mix uppercase, lowercase, digits, and symbols.");
        }
        else if (diversityCount == 2)
        {
            recommendations.Add("Add another character type (symbol or digit) for extra strength.");
        }

        if (CommonPasswords.Contains(password))
        {
            weaknesses.Add("This is one of the most commonly used passwords — it will be guessed immediately.");
            recommendations.Add("Avoid common words/passwords entirely; use a passphrase or a password manager's generator.");
        }

        if (Regex.IsMatch(password, @"(.)\1{2,}"))
        {
            weaknesses.Add("Contains a repeated character run (e.g. 'aaa', '111').");
        }

        if (HasSequentialRun(password))
        {
            weaknesses.Add("Contains a sequential pattern (e.g. '1234', 'abcd').");
            recommendations.Add("Avoid keyboard or alphabetic/numeric sequences.");
        }

        // Score: blend of entropy (capped contribution) and deductions for
        // concrete weaknesses found above. Deliberately simple and
        // explainable rather than a black-box formula.
        var entropyScore = Math.Min(entropyBits / 80.0, 1.0) * 70; // up to 70 pts from entropy
        var diversityScore = diversityCount / 4.0 * 20;             // up to 20 pts from diversity
        var penalty = weaknesses.Count * 12;
        var score = Math.Clamp((int)Math.Round(entropyScore + diversityScore + 10 - penalty), 0, 100);

        if (CommonPasswords.Contains(password)) score = Math.Min(score, 5); // hard cap: known-common passwords are always "very weak"

        var rating = score switch
        {
            < 20 => StrengthRating.VeryWeak,
            < 40 => StrengthRating.Weak,
            < 60 => StrengthRating.Fair,
            < 80 => StrengthRating.Strong,
            _ => StrengthRating.VeryStrong
        };

        if (recommendations.Count == 0)
            recommendations.Add("This password meets current strength guidelines.");

        return new PasswordStrengthResult(score, rating, Math.Round(entropyBits, 1), weaknesses, recommendations);
    }

    private static bool HasSequentialRun(string password, int runLength = 4)
    {
        const string alpha = "abcdefghijklmnopqrstuvwxyz";
        const string digits = "0123456789";
        var lower = password.ToLowerInvariant();

        foreach (var sequence in new[] { alpha, digits })
        {
            for (var i = 0; i <= sequence.Length - runLength; i++)
            {
                var forward = sequence.Substring(i, runLength);
                var backward = new string(forward.Reverse().ToArray());
                if (lower.Contains(forward) || lower.Contains(backward))
                    return true;
            }
        }
        return false;
    }
}
