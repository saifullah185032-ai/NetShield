using System.Windows;
using System.Windows.Controls;

namespace NetShield.Desktop.Views;

public partial class RunningBanner : UserControl
{
    public static readonly DependencyProperty TextProperty = DependencyProperty.Register(
        nameof(Text), typeof(string), typeof(RunningBanner),
        new PropertyMetadata("Running…", (d, e) => ((RunningBanner)d).MessageText.Text = e.NewValue as string ?? string.Empty));

    public RunningBanner()
    {
        InitializeComponent();
        MessageText.Text = Text;
    }

    public string Text
    {
        get => (string)GetValue(TextProperty);
        set => SetValue(TextProperty, value);
    }
}
