using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using NetShield.ScanOrchestration;
using Serilog;

namespace NetShield.Desktop;

/// <summary>
/// Starts the local Python engine (127.0.0.1:8765) when the app starts, if it is not already running, and stops it again
/// when the app exits (only if this app started it). Before this, the engine had to be started by hand in a terminal.
///
/// Safety: the command line is fixed (no user input), the engine is bound to 127.0.0.1 only, and the engine folder is taken
/// only from next to the application or, in a development checkout (a folder that contains a .sln file), from that checkout.
/// An arbitrary "python-engine" folder found elsewhere is never run.
/// </summary>
public sealed class EngineSupervisor
{
    private const int Port = 8765;
    private readonly IPythonEngineService _engine;
    private readonly NetShield.Application.IActivityTracker _activity;
    private Process? _process;

    public EngineSupervisor(IPythonEngineService engine, NetShield.Application.IActivityTracker activity)
    {
        _engine = engine;
        _activity = activity;
    }

    /// <summary>A plain sentence for the log and the Configuration/Dashboard screens.</summary>
    public string Status { get; private set; } = "Engine not started yet.";

    public async Task EnsureRunningAsync()
    {
        try
        {
            if (await _engine.IsHealthyAsync(default))
            {
                Status = "Scan engine already running.";
                return;
            }

            var packaged = PackagedEngine();
            var folder = packaged is null ? FindEngineFolder() : Path.GetDirectoryName(packaged)!;
            if (folder is null)
            {
                Status = "Scan engine not found next to the application. Reinstall NetShield, or (development) start it by hand: uvicorn main:app --host 127.0.0.1 --port 8765 from python-engine.";
                Log.Warning(Status);
                return;
            }

            using var activity = _activity.Begin("Starting scan engine", $"127.0.0.1:{Port}",
                "Launching the local engine that drives Nmap and TShark.", "engine-start");
            string failure;
            if (!(packaged is not null ? TryStartPackaged(packaged, folder, out failure) : TryStart(folder, out failure)))
            {
                Status = failure;
                Log.Warning(Status);
                activity.Complete(failure, false);
                return;
            }

            // Wait up to 20 seconds for it to answer.
            for (var i = 0; i < 40; i++)
            {
                await Task.Delay(500);
                if (_process is { HasExited: true })
                {
                    Status = $"The scan engine stopped right after starting (exit code {_process.ExitCode}). Check that Python and the requirements are installed: pip install -r requirements.txt";
                    Log.Warning(Status);
                    activity.Complete(Status, false);
                    return;
                }
                activity.Report($"waiting for the engine to answer ({(i + 1) / 2.0:0.#}s)");
                if (await _engine.IsHealthyAsync(default))
                {
                    Status = "Scan engine started by NetShield.";
                    Log.Information(Status);
                    activity.Complete("scan engine is up and answering");
                    return;
                }
            }

            Status = "The scan engine did not answer within 20 seconds. Start it by hand to see its messages: uvicorn main:app --host 127.0.0.1 --port 8765";
            Log.Warning(Status);
            activity.Complete(Status, false);
        }
        catch (Exception ex)
        {
            Status = "Could not start the scan engine: " + ex.Message;
            Log.Warning(ex, "Engine start failed.");
        }
    }

    /// <summary>The installed product ships the engine as a ready-to-run program (no Python needed on the PC).</summary>
    internal static string? PackagedEngine()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "engine", "netshield-engine.exe");
        return File.Exists(exe) ? exe : null;
    }

    private bool TryStartPackaged(string exe, string folder, out string failure)
    {
        try
        {
            _process = Process.Start(new ProcessStartInfo(exe)
            {
                WorkingDirectory = folder,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            });
            failure = _process is null ? "The packaged scan engine could not be started." : string.Empty;
            return _process is not null;
        }
        catch (Win32Exception ex)
        {
            failure = "The packaged scan engine could not be started: " + ex.Message;
            return false;
        }
    }

    private bool TryStart(string folder, out string failure)
    {
        // "python" first, then the Windows launcher "py -3".
        var attempts = new[]
        {
            ("python", "-m uvicorn main:app --host 127.0.0.1 --port 8765"),
            ("py", "-3 -m uvicorn main:app --host 127.0.0.1 --port 8765"),
        };
        foreach (var (file, args) in attempts)
        {
            try
            {
                _process = Process.Start(new ProcessStartInfo(file, args)
                {
                    WorkingDirectory = folder,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                });
                if (_process is not null)
                {
                    failure = string.Empty;
                    return true;
                }
            }
            catch (Win32Exception)
            {
                // that launcher is not installed: try the next one
            }
        }
        failure = "Python was not found. Install Python 3 (python.org) and run: pip install -r requirements.txt in the python-engine folder.";
        return false;
    }

    /// <summary>Stops the engine, but only if this application started it.</summary>
    public void Stop()
    {
        try
        {
            if (_process is { HasExited: false })
                _process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            Log.Warning(ex, "Could not stop the scan engine.");
        }
    }

    internal static string? FindEngineFolder()
    {
        var beside = Path.Combine(AppContext.BaseDirectory, "python-engine");
        if (File.Exists(Path.Combine(beside, "main.py"))) return beside;

        // Development checkout only: a parent folder that holds a .sln file AND python-engine\main.py.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "python-engine");
            if (File.Exists(Path.Combine(candidate, "main.py")) && dir.EnumerateFiles("*.sln").Any())
                return candidate;
        }
        return null;
    }
}
