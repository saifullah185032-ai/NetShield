using Microsoft.EntityFrameworkCore;
using NetShield.Infrastructure;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .WriteTo.File(Path.Combine(AppPaths.LogsDirectory, "netshield-api-.log"), rollingInterval: RollingInterval.Day)
    .Enrich.FromLogContext()
    .CreateLogger();
builder.Host.UseSerilog();

builder.Services.AddDbContextFactory<NetShieldDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("Default")
        ?? AppPaths.SqliteConnectionString));

builder.Services.AddHttpClient<IPythonEngineService, PythonEngineService>(client =>
{
    var baseUrl = builder.Configuration["PythonEngine:BaseUrl"] ?? "http://127.0.0.1:8765";
    client.BaseAddress = new Uri(baseUrl);
    // Same per-user token file the Desktop app and the engine use. An explicit
    // PythonEngine:LocalToken in configuration still wins (e.g. a service account).
    var token = builder.Configuration["PythonEngine:LocalToken"];
    if (string.IsNullOrWhiteSpace(token))
        token = EngineToken.GetOrCreate();
    client.DefaultRequestHeaders.Add("X-NetShield-Token", token);
    client.Timeout = TimeSpan.FromSeconds(30);
});

builder.Services.AddSingleton<IScanOrchestrationService, ScanOrchestrationService>();

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

var app = builder.Build();

// The desktop app normally prepares the database; do it here too so the API works on its own and never meets an
// older schema (EnsureCreated does not change an existing database, SchemaUpgrader adds any missing columns).
using (var scope = app.Services.CreateScope())
{
    var dbFactory = scope.ServiceProvider.GetRequiredService<Microsoft.EntityFrameworkCore.IDbContextFactory<NetShieldDbContext>>();
    await using var db = await dbFactory.CreateDbContextAsync();
    await DatabaseBootstrapper.ApplyAsync(db);
}

app.MapGet("/api/health", async (IPythonEngineService engine, CancellationToken ct) =>
{
    var pythonHealthy = await engine.IsHealthyAsync(ct);
    return Results.Ok(new { api = "healthy", pythonEngine = pythonHealthy ? "healthy" : "unreachable" });
});

app.MapPost("/api/scans/discovery", async (
    DiscoveryScanRequest request,
    IScanOrchestrationService orchestrator,
    CancellationToken ct) =>
{
    // Same rules as the desktop app (valid IPv4/CIDR, private space, size cap,
    // real CIDR containment in the authorized ranges) — the Python engine
    // repeats the first three as an independent check.
    var authorizedRanges = app.Configuration.GetSection("ScanDefaults:AuthorizedIpRanges").Get<string[]>() ?? [];
    var decision = ScopeGuard.Evaluate(request.TargetRange, authorizedRanges);
    if (!decision.Allowed)
        return Results.BadRequest(new { error = decision.Reason });

    var networkId = await orchestrator.GetOrCreateNetworkAsync(request.TargetRange, request.Ssid, ct);
    var scanId = await orchestrator.RunDiscoveryScanAsync(networkId, request.TargetRange, ct);
    return Results.Ok(new { scanId, networkId });
});

app.MapControllers();
app.Run();

public record DiscoveryScanRequest(string TargetRange, string? Ssid = null);
