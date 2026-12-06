using NetShield.Agent.Collectors;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.Vulnerability;

namespace NetShield.Agent;

/// <summary>Turns what was collected into findings, a score and an honest list of what was not checked.</summary>
public static class AgentAssessment
{
    public const int SchemaVersion = 1;

    /// <summary>Things this version does not do, listed in every report so a clean result is never mistaken for full coverage.</summary>
    public static readonly string[] Limitations =
    {
        "Vulnerabilities in installed software (CVE matching of the software list) are not checked yet.",
        "Individual missing Windows patches are not identified (only the date of the last successful update installation and a pending restart are checked).",
        "Network traffic is not monitored yet.",
        "Accounts, password policy and BitLocker are not checked yet.",
        "UDP listeners are listed without the owning program.",
    };

    /// <summary>
    /// Port-based findings for what is reachable from OUTSIDE this machine. Ports bound to loopback only are ignored:
    /// unlike a network scan, the Agent knows the bind address, so a database listening on 127.0.0.1 is not a finding.
    /// Uses the same rules as the desktop app's Vulnerability Scanner.
    /// </summary>
    public static List<AgentFinding> ExposureFindings(IEnumerable<ListeningPort> ports)
    {
        var reachable = ports
            .Where(p => p.Protocol == "TCP" && p.Scope != "loopback only")
            .Select(p => p.Port).Distinct().OrderBy(p => p).ToList();
        if (reachable.Count == 0) return new List<AgentFinding>();

        var device = new DiscoveredDeviceDto("this machine", null, null, null, reachable,
            reachable.ToDictionary(p => p, _ => string.Empty));

        var programByPort = ports
            .Where(p => p.Protocol == "TCP" && p.Scope != "loopback only" && p.Process is not null)
            .GroupBy(p => p.Port).ToDictionary(g => g.Key, g => g.First());

        return new VulnerabilityAnalyzer().Analyze(new[] { device })
            .Select(f => new AgentFinding(
                "Listening port", f.Severity,
                $"[Port {f.Port}] {f.Description}",
                $"TCP port {f.Port} is bound to a non-loopback address, so other machines can reach it" +
                    (f.Port is int port && programByPort.TryGetValue(port, out var owner) ? $" (listening program: {owner.Process}, PID {owner.ProcessId})" : string.Empty) +
                    $". {f.ConfidenceLevel}",
                f.Remediation))
            .ToList();
    }

    public static List<AgentFinding> ConfigurationFindings(IEnumerable<PostureCheck> checks) =>
        checks.Where(c => c.Status == CheckStatus.Fail)
              .Select(c => new AgentFinding("Configuration", c.Severity, c.Problem ?? c.Title, c.Evidence, c.Remediation))
              .ToList();

    /// <summary>Same formula and weights as the desktop app (shared RiskScoringService). Informational items are not scored.</summary>
    public static AgentRisk Score(IEnumerable<AgentFinding> findings)
    {
        // The basis decides whether a finding is scored: keyword-only CVE leads are listed but not counted (same rule as the desktop app).
        var entities = findings.Select(f => new VulnerabilityEntity { Severity = f.Severity, ConfidenceLevel = f.Basis }).ToList();
        var risk = RiskScoringService.Calculate(entities);
        return new AgentRisk(risk.Score, risk.Grade, risk.Explanation);
    }

    public static AssessmentResult Assess(HostInfo host, IRegistryReader registry, Func<List<ListeningPort>> listeningPorts,
        string toolVersion, DateTime startedUtc, Func<DateTime>? clock = null, Action<string>? progress = null)
    {
        // progress receives one plain sentence per real step (used by the console output); it never changes the result.
        progress?.Invoke("Reading installed software");
        var software = SoftwareInventory.Collect(registry);
        progress?.Invoke($"Reading listening ports and the program that owns each one ({software.Count} programs found)");
        var ports = listeningPorts();
        progress?.Invoke($"Running configuration checks ({ports.Count} listening ports found)");
        var posture = PostureChecks.Evaluate(registry);

        progress?.Invoke("Working out findings and the risk score");
        var findings = ConfigurationFindings(posture).Concat(ExposureFindings(ports))
            .OrderByDescending(f => f.Severity).ThenBy(f => f.Source, StringComparer.Ordinal).ToList();

        var notChecked = new List<string>(Limitations);
        foreach (var unknown in posture.Where(c => c.Status == CheckStatus.Unknown))
            notChecked.Add($"{unknown.Title}: {unknown.Evidence}");

        return new AssessmentResult(SchemaVersion, toolVersion, startedUtc, (clock ?? (() => DateTime.UtcNow))(),
            host, software, ports, posture, findings, Score(findings), notChecked);
    }

    /// <summary>Adds the installed-software CVE findings to a finished assessment: merges and re-sorts the findings, recomputes the score,
    /// and replaces the "CVE matching not done" limitation with an honest statement of how much was covered.</summary>
    public static AssessmentResult WithCve(AssessmentResult result, CveRun run)
    {
        var findings = result.Findings.Concat(run.Findings)
            .OrderByDescending(f => f.Severity).ThenBy(f => f.Source, StringComparer.Ordinal).ToList();

        var notChecked = result.NotChecked.Where(n => !n.Contains("CVE matching", StringComparison.Ordinal)).ToList();
        notChecked.Add($"CVE matching covered {run.Recognised} of {run.Total} installed programs: only programs on the built-in list of recognised products are looked up, " +
                       "by exact version; all other programs were not checked.");
        notChecked.AddRange(run.Notes);

        return result with { Findings = findings, Risk = Score(findings), NotChecked = notChecked };
    }

    /// <summary>Exit code 1 when anything at or above the threshold was found, else 0 (0 when no threshold was given).</summary>
    public static int ExitCode(AssessmentResult result, Severity? threshold) =>
        threshold is { } t && result.Findings.Any(f => f.Severity >= t) ? 1 : 0;
}
