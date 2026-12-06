using NetShield.Domain.Entities;

namespace NetShield.Agent;

public record HostInfo(string MachineName, string OsDescription, string Architecture, bool Elevated, string UserName);

public record SoftwareItem(string Name, string? Version, string? Publisher);

/// <param name="Scope">"all interfaces", "loopback only" or "specific address": whether anything beyond this machine can reach it.</param>
public record ListeningPort(string Protocol, string Address, int Port, string Scope, int? ProcessId = null, string? Process = null);

public enum CheckStatus { Pass, Fail, Unknown }

/// <param name="Title">The healthy state, phrased as a statement that should be true ("Windows Firewall is on...").</param>
/// <param name="Problem">When the check fails: what is actually wrong, phrased as the problem ("Windows Firewall is OFF..."). Findings use this, never the healthy-state title,
/// so a finding can never read as the opposite of what it reports.</param>
public record PostureCheck(string Id, string Title, CheckStatus Status, Severity Severity, string Evidence, string Remediation, string? Problem = null);

/// <param name="Source">"Listening port" or "Configuration".</param>
/// <param name="Basis">How the finding was established. Starts with "NVD keyword match" for CVE leads found only by keyword search; those are listed but not scored.</param>
public record AgentFinding(string Source, Severity Severity, string Title, string Evidence, string Remediation, string Basis = "Heuristic");

public record AgentRisk(int Score, string Grade, string Explanation);

/// <summary>The whole result, written to result.json. SchemaVersion changes only when the shape changes incompatibly.</summary>
public record AssessmentResult(
    int SchemaVersion,
    string ToolVersion,
    DateTime StartedUtc,
    DateTime FinishedUtc,
    HostInfo Host,
    List<SoftwareItem> Software,
    List<ListeningPort> ListeningPorts,
    List<PostureCheck> PostureChecks,
    List<AgentFinding> Findings,
    AgentRisk Risk,
    List<string> NotChecked);
