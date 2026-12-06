using System.Windows;
using System.Windows.Controls;
using NetShield.Desktop.ViewModels;

namespace NetShield.Desktop.Views;

public partial class ConfigurationView : UserControl
{
    public ConfigurationView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    // A PasswordBox cannot be data-bound (on purpose), so its content is passed to the view model here.
    private void OnNvdKeyChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is ConfigurationViewModel vm && sender is PasswordBox box)
            vm.NewNvdKey = box.Password;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is ConfigurationViewModel vm)
            vm.NvdKeyBoxCleared += () => NvdKeyBox.Clear();
    }
}
