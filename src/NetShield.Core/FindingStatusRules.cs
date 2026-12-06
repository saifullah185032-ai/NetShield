using NetShield.Domain.Entities;

namespace NetShield.RiskAssessment;

/// <summary>Which finding statuses still count (are scored, listed and reported). Lives in Core so the scoring needs nothing heavier than the domain types.</summary>
public static class FindingStatusRules
{
    public static bool IsActive(FindingStatus status) => status is FindingStatus.Open or FindingStatus.Acknowledged;
}
