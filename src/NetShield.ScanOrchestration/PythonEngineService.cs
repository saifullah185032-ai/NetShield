using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetShield.Application.DTOs;

namespace NetShield.ScanOrchestration;

public enum PythonJobType { Discovery, WifiScan, PasswordAnalysis, VulnerabilityCheck, TrafficSummary, PortScan }

public record PythonJobRequest(PythonJobType JobType, Dictionary<string, object> Parameters);
public record PythonJobAccepted(string JobId);
/// <param name="Detail">The tool's latest real event (for example "Found open port 445/tcp on 192.168.100.10"), when it reports any.</param>
/// <param name="EtaSeconds">The tool's own estimate of the time left, when it reports one.</param>
public record PythonJobStatus(string JobId, string Status, int? ProgressPercent, string? Error = null, string? Detail = null, int? EtaSeconds = null);

/// <summary>
/// Sole integration point with the Python security engine. Every call is a structured,
/// pre-defined job type with validated parameters — never a raw command string, so the
/// API surface cannot be used to execute arbitrary commands on the host.
/// </summary>
public interface IPythonEngineService
{
    Task<bool> IsHealthyAsync(CancellationToken ct);
    Task<PythonJobAccepted> SubmitJobAsync(PythonJobRequest request, CancellationToken ct);
    Task<PythonJobStatus> GetJobStatusAsync(string jobId, CancellationToken ct);
    Task<T?> GetJobResultAsync<T>(string jobId, CancellationToken ct);
    Task CancelJobAsync(string jobId, CancellationToken ct);
    Task<List<TrafficInterfaceDto>> GetTrafficInterfacesAsync(CancellationToken ct);
}

public class PythonEngineService : IPythonEngineService
{
    private readonly HttpClient _http;

    // System.Net.Http.Json's PostAsJsonAsync/ReadFromJsonAsync default to
    // camelCase property names ("Web" defaults) already, matching the
    // Python engine's responses (jobId, progressPercent, etc.) — but they do
    // NOT serialize enums as strings by default (PythonJobType.Discovery
    // would otherwise go over the wire as the integer 0, not "Discovery",
    // which Python's string-based JobType enum would then reject). This
    // adds just that one piece explicitly.
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public PythonEngineService(HttpClient http)
    {
        _http = http; // configured with base address + local bearer token in Program.cs/App.xaml.cs
    }

    public async Task<bool> IsHealthyAsync(CancellationToken ct)
    {
        try
        {
            var resp = await _http.GetAsync("/health", ct);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            // Python failures must never crash the .NET app — the caller
            // (ScanOrchestrationService) surfaces a clear "Python engine is
            // not reachable" message to the user when this returns false.
            return false;
        }
    }

    public async Task<PythonJobAccepted> SubmitJobAsync(PythonJobRequest request, CancellationToken ct)
    {
        var resp = await _http.PostAsJsonAsync("/jobs", request, JsonOptions, ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.Unauthorized)
        {
            throw new HttpRequestException(
                "The Python engine rejected NetShield's token. If the engine was started by an older build " +
                "(which used a fixed placeholder token), stop it and start it again so it picks up the token in " +
                $"'{EngineToken.FilePath}'.");
        }
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct);
            throw new HttpRequestException(
                $"Python engine rejected the job submission ({(int)resp.StatusCode} {resp.StatusCode}): {body}");
        }
        return (await resp.Content.ReadFromJsonAsync<PythonJobAccepted>(JsonOptions, ct))!;
    }

    public async Task<PythonJobStatus> GetJobStatusAsync(string jobId, CancellationToken ct)
    {
        var resp = await _http.GetAsync($"/jobs/{jobId}", ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<PythonJobStatus>(JsonOptions, ct))!;
    }

    public async Task<T?> GetJobResultAsync<T>(string jobId, CancellationToken ct)
    {
        var resp = await _http.GetAsync($"/jobs/{jobId}/result", ct);
        if (!resp.IsSuccessStatusCode) return default;
        return await resp.Content.ReadFromJsonAsync<T>(JsonOptions, ct);
    }

    public async Task CancelJobAsync(string jobId, CancellationToken ct)
    {
        await _http.PostAsync($"/jobs/{jobId}/cancel", null, ct);
    }

    public async Task<List<TrafficInterfaceDto>> GetTrafficInterfacesAsync(CancellationToken ct)
    {
        var resp = await _http.GetAsync("/interfaces", ct);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct);
            throw new HttpRequestException($"Could not list capture interfaces: {body}");
        }
        var envelope = await resp.Content.ReadFromJsonAsync<InterfaceListEnvelope>(JsonOptions, ct);
        return envelope?.Interfaces ?? new List<TrafficInterfaceDto>();
    }

    private record InterfaceListEnvelope(List<TrafficInterfaceDto> Interfaces);
}
