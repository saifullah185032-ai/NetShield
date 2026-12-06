namespace NetShield.Desktop;

/// <summary>One cancellable run per screen: Begin() hands out a fresh token, Cancel() stops the run that is in progress.</summary>
public sealed class RunCancellation
{
    private CancellationTokenSource? _cts;

    public CancellationToken Begin()
    {
        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        return _cts.Token;
    }

    public void Cancel() => _cts?.Cancel();
}
