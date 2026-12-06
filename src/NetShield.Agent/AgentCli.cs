using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using NetShield.Agent.Collectors;
using NetShield.Domain.Entities;

namespace NetShield.Agent;

public record AgentOptions(string Command, string? OutputDir, HashSet<string> Formats, Severity? Threshold, bool Quiet, bool Cve = false, IReadOnlyList<string>? Paths = null);

/// <summary>Exit codes: 0 done and nothing at or above the threshold; 1 done, findings at or above the threshold;
/// 2 usage error; 3 prerequisite missing (not Windows); 10 unexpected error.</summary>
public static class AgentCli
{
    public const string Usage = """
        netshield-agent <command> [options]

        Commands
          scan        Assess THIS machine: software, listening ports, configuration checks; writes a report (default)
          inventory   Software and listening ports only
          compare <before.json> <after.json>
                      Compare two result.json files (what is new, what is fixed, how the score moved); works on any computer
          selftest    Show what this run can and cannot check
          version

        Options
          --output-dir <path>             Folder for result.json and report.html (default: .\netshield-<host>-<time>)
          --format json,html              Which files to write (default: json,html)
          --severity-threshold <level>    low | medium | high | critical: exit code 1 if a finding is at or above it
          --cve                           Also look up CVEs for recognised installed programs in NVD (needs internet)
          --quiet                         Print only errors
        """;

    private static readonly string[] Commands = { "scan", "inventory", "compare", "selftest", "version" };

    public static (AgentOptions? Options, string? Error) Parse(string[] args)
    {
        var command = "scan";
        var rest = args.ToList();
        if (rest.Count > 0 && !rest[0].StartsWith('-'))
        {
            command = rest[0].ToLowerInvariant();
            rest.RemoveAt(0);
        }
        if (!Commands.Contains(command)) return (null, $"Unknown command '{command}'.");

        string? outputDir = null;
        var formats = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "json", "html" };
        Severity? threshold = null;
        var quiet = false;
        var cve = false;
        var paths = new List<string>();

        for (var i = 0; i < rest.Count; i++)
        {
            switch (rest[i])
            {
                case "--quiet": quiet = true; break;
                case "--cve": cve = true; break;
                case "--output-dir":
                    if (++i >= rest.Count) return (null, "--output-dir needs a folder path.");
                    outputDir = rest[i];
                    break;
                case "--format":
                    if (++i >= rest.Count) return (null, "--format needs a list such as json,html.");
                    var chosen = rest[i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Select(f => f.ToLowerInvariant()).ToList();
                    if (chosen.Count == 0 || chosen.Any(f => f is not ("json" or "html")))
                        return (null, "--format accepts only json and html.");
                    formats = new HashSet<string>(chosen, StringComparer.OrdinalIgnoreCase);
                    break;
                case "--severity-threshold":
                    if (++i >= rest.Count) return (null, "--severity-threshold needs low, medium, high or critical.");
                    if (!Enum.TryParse<Severity>(rest[i], ignoreCase: true, out var level) || level == Severity.Informational)
                        return (null, "--severity-threshold must be low, medium, high or critical.");
                    threshold = level;
                    break;
                default:
                    if (command == "compare" && !rest[i].StartsWith('-')) { paths.Add(rest[i]); break; }
                    return (null, $"Unknown option '{rest[i]}'.");
            }
        }
        if (command == "compare" && paths.Count != 2)
            return (null, "compare needs exactly two files: netshield-agent compare <before.json> <after.json>.");
        return (new AgentOptions(command, outputDir, formats, threshold, quiet, cve, paths), null);
    }

    public static string ToolVersion() => NetShield.Agent.ToolVersion.Current;

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        var (options, problem) = Parse(args);
        if (options is null)
        {
            error.WriteLine(problem);
            error.WriteLine();
            error.WriteLine(Usage);
            return 2;
        }

        if (options.Command == "version") { output.WriteLine($"netshield-agent {ToolVersion()}"); return 0; }
        if (options.Command == "compare") return RunCompare(options, output, error);
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            error.WriteLine("The NetShield Agent currently supports Windows only.");
            return 3;
        }

        try
        {
            return RunWindows(options, output, error);
        }
        catch (Exception ex)
        {
            error.WriteLine($"Unexpected error: {ex.Message}");
            return 10;
        }
    }

    private static int RunCompare(AgentOptions options, TextWriter output, TextWriter error)
    {
        try
        {
            var before = AgentCompare.Load(options.Paths![0]);
            var after = AgentCompare.Load(options.Paths[1]);
            var comparison = AgentCompare.Compare(before, after);
            output.Write(AgentCompare.ToText(comparison, before, after));

            // Exit 1 when something new at or above the threshold appeared (so a script can fail a build or raise an alert).
            return options.Threshold is { } t && comparison.NewFindings.Any(f => f.Severity >= t) ? 1 : 0;
        }
        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or InvalidDataException or UnauthorizedAccessException)
        {
            error.WriteLine($"Could not compare: {ex.Message}");
            return 2;
        }
    }

    [SupportedOSPlatform("windows")]
    private static int RunWindows(AgentOptions options, TextWriter output, TextWriter error)
    {
        var elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        var host = new HostInfo(Environment.MachineName, RuntimeInformation.OSDescription,
            RuntimeInformation.OSArchitecture.ToString(), elevated, Environment.UserName);
        var registry = new WindowsRegistryReader();

        if (options.Command == "selftest")
        {
            output.WriteLine($"Machine: {host.MachineName}  ({host.OsDescription}, {host.Architecture})");
            output.WriteLine($"Running as: {host.UserName} ({(elevated ? "Administrator" : "standard user")})");
            output.WriteLine($"Registry readable: {(registry.GetSubKeyNames(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall").Count > 0 ? "yes" : "NO")}");
            output.WriteLine($"Listening ports readable: {(ListeningPorts.Collect().Count > 0 ? "yes" : "no entries returned")}");
            output.WriteLine();
            output.WriteLine("This version does not check:");
            foreach (var limit in AgentAssessment.Limitations) output.WriteLine("  - " + limit);
            return 0;
        }

        var ui = new AgentConsole(output, options.Quiet);
        ui.Banner(ToolVersion(), host);

        var started = DateTime.UtcNow;
        var result = AgentAssessment.Assess(host, registry, ListeningPorts.Collect, ToolVersion(), started, null, ui.Step);

        if (options.Command == "scan" && options.Cve)
        {
            try
            {
                ui.Step("Looking up known vulnerabilities (CVE) for recognised programs in NVD: needs internet, can take a minute");
                using var http = new HttpClient();
                var lookup = new NetShield.Vulnerability.CveLookupService(http, NetShield.Vulnerability.NvdCache.CreateDefault());
                var run = AgentCve.RunAsync(result.Software, lookup, CancellationToken.None).GetAwaiter().GetResult();
                result = AgentAssessment.WithCve(result, run);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                // No internet or NVD unreachable: the assessment still completes, and the report says the CVE step did not run.
                result = result with { NotChecked = result.NotChecked.Append($"The CVE lookup could not run: {ex.Message}").ToList() };
                ui.Step("The CVE lookup could not run (no internet or NVD unreachable); the rest of the assessment is complete");
            }
        }

        if (options.Command == "inventory")
            result = result with { PostureChecks = new(), Findings = new(), Risk = new AgentRisk(100, "n/a", "Inventory only: no checks were run."), NotChecked = new() { "Inventory-only run: no configuration checks or findings." } };

        var folder = options.OutputDir ?? $".\\netshield-{host.MachineName}-{DateTime.Now:yyyyMMdd-HHmmss}";
        Directory.CreateDirectory(folder);
        var written = new List<string>();
        if (options.Formats.Contains("json"))
        {
            var path = Path.Combine(folder, "result.json");
            File.WriteAllText(path, AgentReport.ToJson(result));
            written.Add(path);
        }
        if (options.Formats.Contains("html"))
        {
            var path = Path.Combine(folder, "report.html");
            File.WriteAllText(path, AgentReport.ToHtml(result));
            written.Add(path);
        }

        ui.Step("Writing the report files");
        ui.Summary(result, written, elevated);

        return AgentAssessment.ExitCode(result, options.Threshold);
    }
}
