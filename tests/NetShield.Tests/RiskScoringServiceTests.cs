using FluentAssertions;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using Xunit;

namespace NetShield.Tests;

public class RiskScoringServiceTests
{
    private static VulnerabilityEntity Finding(Severity severity) => new() { Severity = severity, Description = "test" };

    [Fact]
    public void No_findings_scores_perfect_100_grade_A()
    {
        var result = RiskScoringService.Calculate(new List<VulnerabilityEntity>());

        result.Score.Should().Be(100);
        result.Grade.Should().Be("A");
    }

    [Fact]
    public void A_single_critical_finding_deducts_exactly_25_points()
    {
        var result = RiskScoringService.Calculate(new[] { Finding(Severity.Critical) });

        result.Score.Should().Be(75);
    }

    [Fact]
    public void Score_never_goes_below_zero_however_many_findings()
    {
        var manyFindings = Enumerable.Range(0, 20).Select(_ => Finding(Severity.Critical));

        var result = RiskScoringService.Calculate(manyFindings);

        result.Score.Should().Be(0);
        result.Grade.Should().Be("F");
    }

    [Theory]
    [InlineData(100, "A")]
    [InlineData(80, "B")]
    [InlineData(65, "C")]
    [InlineData(45, "D")]
    [InlineData(10, "F")]
    public void Grade_boundaries_match_the_documented_thresholds(int targetScoreApprox, string expectedGrade)
    {
        // Build a finding set that lands at or near the target score using
        // only Low-severity findings (-1 each), to probe grade boundaries precisely.
        var deduction = 100 - targetScoreApprox;
        var findings = Enumerable.Range(0, deduction).Select(_ => Finding(Severity.Low));

        var result = RiskScoringService.Calculate(findings);

        result.Grade.Should().Be(expectedGrade);
    }

    [Fact]
    public void Counts_by_severity_are_accurate()
    {
        var findings = new[]
        {
            Finding(Severity.Critical), Finding(Severity.Critical),
            Finding(Severity.High),
            Finding(Severity.Medium), Finding(Severity.Medium), Finding(Severity.Medium),
            Finding(Severity.Low)
        };

        var result = RiskScoringService.Calculate(findings);

        result.CriticalCount.Should().Be(2);
        result.HighCount.Should().Be(1);
        result.MediumCount.Should().Be(3);
        result.LowCount.Should().Be(1);
    }

    [Fact]
    public void Explanation_states_the_formula_and_actual_counts()
    {
        var result = RiskScoringService.Calculate(new[] { Finding(Severity.Critical), Finding(Severity.High) });

        result.Explanation.Should().Contain("Critical -25");
        result.Explanation.Should().Contain("High -12");
        result.Explanation.Should().Contain("1 critical");
        result.Explanation.Should().Contain("1 high");
    }
}
