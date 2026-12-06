using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows.Media;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Infrastructure;

namespace NetShield.Desktop;

/// <summary>
/// What the bottom bar shows: the newest running operation (spinner, what it is doing, elapsed and typical time, a progress bar) plus a rotating tip.
/// Estimates are learned from this PC's own earlier runs of the same kind and stored in %LocalAppData%\NetShield\activity-history.json.
/// Operations may be started from any thread; the bar is refreshed from a UI timer.
/// </summary>
public sealed partial class ActivityTracker : ObservableObject, NetShield.Application.IActivityTracker
{
    private static readonly string[] SpinnerFrames = { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };

    private readonly object _gate = new();
    private readonly List<Handle> _active = new();
    private readonly Dictionary<string, List<double>> _history;
    private readonly string _historyPath = Path.Combine(AppPaths.DataDirectory, "activity-history.json");
    private readonly DispatcherTimer _timer;
    private int _tick;
    private int _tipIndex;

    private sealed record Finished(string Title, bool Neutral, bool Success, TimeSpan Elapsed, string Log, string Summary, bool Cancelled);
    private bool _wasBusy;
    private volatile Finished? _finished;
    private DateTime _finishedAtUtc;
    private static readonly TimeSpan FinishedStaysFor = TimeSpan.FromMinutes(2);

    private static Brush Solid(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
    private static readonly Brush GreenBrush = Solid(0x3D, 0xDC, 0x97);
    private static readonly Brush RedBrush = Solid(0xE5, 0x48, 0x4D);
    private static readonly Brush GreyBrush = Solid(0x9A, 0x9A, 0xA5);
    private static readonly Brush AmberBrush = Solid(0xF5, 0xA5, 0x24);

    [ObservableProperty] private bool isBusy;
    [ObservableProperty] private string spinner = SpinnerFrames[0];
    [ObservableProperty] private string cursor = "▍";
    [ObservableProperty] private string title = string.Empty;
    [ObservableProperty] private string description = string.Empty;
    [ObservableProperty] private string detail = string.Empty;
    [ObservableProperty] private string timing = string.Empty;
    [ObservableProperty] private string tip = string.Empty;
    [ObservableProperty] private string others = string.Empty;
    [ObservableProperty] private double progress;
    [ObservableProperty] private bool isIndeterminate = true;
    [ObservableProperty] private string logText = string.Empty;
    [ObservableProperty] private string percentText = string.Empty;
    [ObservableProperty] private string stateLabel = "RUNNING";
    [ObservableProperty] private string elapsedText = "0:00";
    [ObservableProperty] private string estimateText = string.Empty;
    [ObservableProperty] private double dotOpacity = 1.0;
    [ObservableProperty] private bool isOverEstimate;
    [ObservableProperty] private bool isVisible;
    [ObservableProperty] private bool isExpanded = true;
    [ObservableProperty] private string resultText = string.Empty;
    [ObservableProperty] private string detailsLabel = "Hide";

    partial void OnIsExpandedChanged(bool value) => DetailsLabel = value ? "Hide" : "Details";

    /// <summary>Shows or hides the progress bar and live log (the one-line header always stays).</summary>
    [RelayCommand]
    private void ToggleDetails() => IsExpanded = !IsExpanded;
    [ObservableProperty] private bool isFinished;
    [ObservableProperty] private Brush stateBrush = GreenBrush;

    /// <summary>Closes the COMPLETED / FAILED panel.</summary>
    [RelayCommand]
    private void Dismiss()
    {
        _finished = null;
        IsFinished = false;
        IsVisible = IsBusy;
    }

    public ActivityTracker()
    {
        _history = LoadHistory(_historyPath);
        var dispatcher = System.Windows.Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher;
        _timer = new DispatcherTimer(DispatcherPriority.Background, dispatcher) { Interval = TimeSpan.FromMilliseconds(150) };
        _timer.Tick += (_, _) => OnTick();
        _timer.Start();
    }

    public NetShield.Application.IActivityHandle Begin(string name, string? target = null, string? description = null,
        string? historyKey = null, TimeSpan? knownDuration = null)
    {
        TimeSpan? estimate;
        lock (_gate)
        {
            estimate = NetShield.Application.ActivityMath.Estimate(
                historyKey is not null && _history.TryGetValue(historyKey, out var past) ? past : null, knownDuration);
        }

        _finished = null; // a new run replaces the previous result panel
        var handle = new Handle(this, name, target, description, historyKey, estimate);
        handle.AddLog(target is null ? "started" : $"started on {target}");
        if (!string.IsNullOrWhiteSpace(description)) handle.AddLog(description!);
        lock (_gate) _active.Add(handle);
        return handle;
    }

    private void End(Handle handle)
    {
        var seconds = handle.Elapsed.TotalSeconds;
        lock (_gate)
        {
            _active.Remove(handle);
            if (handle.HistoryKey is not null)
            {
                _history.TryGetValue(handle.HistoryKey, out var past);
                _history[handle.HistoryKey] = NetShield.Application.ActivityMath.AddToHistory(past, seconds);
            }
        }
        SaveHistory();

        // Leave a result behind so the console shows COMPLETED / FAILED / FINISHED instead of just disappearing.
        // Very short runs and the periodic monitoring check do not leave a panel (it would flash every interval).
        if (handle.HasOutcome || (handle.Elapsed >= TimeSpan.FromSeconds(3) && !handle.Name.StartsWith("Monitoring", StringComparison.Ordinal)))
        {
            if (!handle.HasOutcome) handle.AddLog("finished");
            _finishedAtUtc = DateTime.UtcNow;
            _finished = new Finished(handle.Target is null ? handle.Name : $"{handle.Name} · {handle.Target}",
                !handle.HasOutcome, handle.Success, handle.Elapsed, handle.LogTail(5),
                handle.HasOutcome ? handle.ResultSummary : "ended without reporting an outcome", handle.WasCancelled);
        }
    }

    private void ShowFinished()
    {
        var f = _finished;
        if (f is null || DateTime.UtcNow - _finishedAtUtc > FinishedStaysFor)
        {
            if (IsFinished || IsVisible) { IsFinished = false; IsVisible = false; }
            return;
        }
        if (IsFinished) return; // already drawn

        IsFinished = true;
        IsVisible = true;
        IsExpanded = false;          // a finished run collapses to a single status line; "Details" opens the log again
        _wasBusy = false;
        ResultText = f.Summary;
        StateLabel = f.Cancelled ? "CANCELLED" : f.Neutral ? "FINISHED" : f.Success ? "COMPLETED" : "FAILED";
        StateBrush = f.Cancelled ? AmberBrush : f.Neutral ? GreyBrush : f.Success ? GreenBrush : RedBrush;
        Title = f.Title;
        ElapsedText = NetShield.Application.ActivityMath.FormatDuration(f.Elapsed);
        EstimateText = "total time";
        IsIndeterminate = false;
        Progress = 100;
        PercentText = f.Success && !f.Cancelled || f.Neutral ? "100%" : "STOPPED";
        Others = string.Empty;
        Tip = string.Empty;
        DotOpacity = 1.0;
        LogText = f.Log;
    }

    private void OnTick()
    {
        _tick++;
        Handle? current;
        int count;
        lock (_gate)
        {
            current = _active.LastOrDefault();
            count = _active.Count;
        }

        if (current is null)
        {
            if (IsBusy) IsBusy = false;
            ShowFinished();
            return;
        }

        if (!_wasBusy) { IsExpanded = true; _wasBusy = true; } // a new run opens the full console
        ResultText = string.Empty;
        IsBusy = true;
        IsVisible = true;
        IsFinished = false;
        StateBrush = GreenBrush;
        Spinner = SpinnerFrames[_tick % SpinnerFrames.Length];
        Cursor = (_tick / 3) % 2 == 0 ? "▍" : " ";
        Title = current.Target is null ? current.Name : $"{current.Name} · {current.Target}";
        Description = current.Description ?? string.Empty;
        Detail = current.Detail ?? string.Empty;
        Others = count > 1 ? $"+{count - 1} more running" : string.Empty;

        var elapsed = current.Elapsed;
        var fraction = current.Fraction ?? NetShield.Application.ActivityMath.Fraction(elapsed, current.Estimate);
        IsIndeterminate = fraction is null;
        Progress = (fraction ?? 0) * 100;
        Timing = NetShield.Application.ActivityMath.Timing(elapsed, current.Estimate);

        ElapsedText = NetShield.Application.ActivityMath.FormatDuration(elapsed);
        EstimateText = current.Estimate is { } est ? "usually " + NetShield.Application.ActivityMath.FormatDuration(est) : "no estimate yet";
        IsOverEstimate = NetShield.Application.ActivityMath.IsOverEstimate(elapsed, current.Estimate);
        StateLabel = IsOverEstimate ? "TAKING LONGER THAN USUAL" : "RUNNING";
        PercentText = fraction is null ? string.Empty : $"{Progress:0}%";
        DotOpacity = (_tick / 3) % 2 == 0 ? 1.0 : 0.35;

        // A true heartbeat: if nothing new was reported for 15 seconds, say so (with the real elapsed time) instead of going silent.
        if (elapsed - current.LastLogAt >= TimeSpan.FromSeconds(15))
        {
            var idle = elapsed - current.LastProgressAt;
            if (elapsed >= TimeSpan.FromMinutes(3) && idle >= TimeSpan.FromMinutes(2))
                current.Heartbeat($"no new progress for {NetShield.Application.ActivityMath.FormatDuration(idle)}: one slow or silent device can hold a scan back. " +
                                  "Press Cancel and run again with Quick intensity, or exclude that device (Configuration).");
            else
                current.Heartbeat(IsOverEstimate ? "still working: this is taking longer than the usual time on this PC"
                                                 : "still working, waiting for the tool to return its result");
        }
        LogText = current.LogTail(4);

        if (string.IsNullOrEmpty(Tip) || _tick % 55 == 0)
            Tip = "TIP  " + NetShield.Application.ActivityTips.At(_tipIndex++);
    }

    private static Dictionary<string, List<double>> LoadHistory(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<Dictionary<string, List<double>>>(File.ReadAllText(path)) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { }
        return new Dictionary<string, List<double>>();
    }

    private void SaveHistory()
    {
        try
        {
            string json;
            lock (_gate) json = JsonSerializer.Serialize(_history);
            File.WriteAllText(_historyPath, json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the estimate is a convenience, never a reason to fail */ }
    }

    private sealed class Handle : NetShield.Application.IActivityHandle
    {
        private readonly ActivityTracker _owner;
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private int _ended;

        public Handle(ActivityTracker owner, string name, string? target, string? description, string? historyKey, TimeSpan? estimate)
        {
            _owner = owner;
            Name = name;
            Target = target;
            Description = description;
            HistoryKey = historyKey;
            Estimate = estimate;
        }

        public string Name { get; }
        public string? Target { get; }
        public string? Description { get; }
        public string? HistoryKey { get; }
        public TimeSpan? Estimate { get; }
        public volatile string? Detail;
        private double _fraction = double.NaN;
        public double? Fraction => double.IsNaN(_fraction) ? null : _fraction;
        public TimeSpan Elapsed => _clock.Elapsed;

        private readonly List<string> _log = new();
        private string _lastDetail = string.Empty;
        public TimeSpan LastLogAt { get; private set; }
        public volatile bool HasOutcome;
        public volatile bool Success = true;

        public string ResultSummary { get; private set; } = string.Empty;
        public volatile bool WasCancelled;

        public void Cancelled(string summary)
        {
            WasCancelled = true;
            Complete(summary, false);
        }

        public void Complete(string summary, bool success = true)
        {
            Success = success;
            HasOutcome = true;
            ResultSummary = summary;
            AddLog($"{(success ? "completed" : "FAILED")}: {summary}");
        }

        /// <summary>Adds one timestamped line to this operation's console log (only real events are ever logged).</summary>
        private bool _lastWasHeartbeat;

        /// <summary>A "still working" line replaces the previous one instead of piling up, so a long run does not fill the log with the same sentence.</summary>
        public void Heartbeat(string line)
        {
            var t = Elapsed;
            lock (_log)
            {
                var text = $"[{(int)t.TotalMinutes:00}:{t.Seconds:00}] {line}";
                if (_lastWasHeartbeat && _log.Count > 0) _log[^1] = text; else _log.Add(text);
                _lastWasHeartbeat = true;
                LastLogAt = t;
            }
        }

        public void AddLog(string line)
        {
            var t = Elapsed;
            lock (_log)
            {
                _lastWasHeartbeat = false;
                _log.Add($"[{(int)t.TotalMinutes:00}:{t.Seconds:00}] {line}");
                if (_log.Count > 40) _log.RemoveAt(0);
                LastLogAt = t;
            }
        }

        public string LogTail(int count)
        {
            lock (_log) return string.Join(Environment.NewLine, _log.Skip(Math.Max(0, _log.Count - count)));
        }

        /// <summary>When the tool last reported something new (a new percentage or a new event). Used to say plainly when a run has stopped moving.</summary>
        public TimeSpan LastProgressAt { get; private set; }

        public void Report(string detail, double? fraction = null)
        {
            if (fraction is { } newFraction && Math.Abs(Math.Clamp(newFraction, 0, 1) - _fraction) > 0.0005) LastProgressAt = Elapsed;
            if (!string.IsNullOrWhiteSpace(detail) && detail != _lastDetail) LastProgressAt = Elapsed;
            Detail = detail;
            if (fraction is { } f) _fraction = Math.Clamp(f, 0, 1);
            if (!string.IsNullOrWhiteSpace(detail) && detail != _lastDetail)
            {
                _lastDetail = detail;
                AddLog(detail);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _ended, 1) == 0) _owner.End(this);
        }
    }
}
