namespace NetShield.Desktop.ViewModels;

/// <summary>
/// Implemented by screens that stay alive while the person visits other screens (so a running scan keeps its state and
/// its result is still there on return). Called each time the person comes back to the screen, so it can refresh
/// anything that other screens may have changed. It must never disturb work that is still running.
/// </summary>
public interface INavigationAware
{
    void OnNavigatedTo();
}
