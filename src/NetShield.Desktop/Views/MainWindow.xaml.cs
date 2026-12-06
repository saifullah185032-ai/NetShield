using System.Windows;
using System.Windows.Controls;
using NetShield.Desktop.ViewModels;

namespace NetShield.Desktop.Views;

public partial class MainWindow : Window
{
    // The size a page is designed for. A window smaller than this makes the page scroll (instead of cutting off tables and panels).
    private const double MinPageHeight = 700;
    private const double MinPageWidth = 900;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = viewModel;
        Loaded += (_, _) => ResizePage();
    }

    private void PageScroll_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (e.ViewportHeightChange != 0 || e.ViewportWidthChange != 0) ResizePage();
    }

    /// <summary>The page is as large as the viewport, but never smaller than its design size.</summary>
    private void ResizePage()
    {
        PageHost.Height = Math.Max(PageScroll.ViewportHeight, MinPageHeight);
        PageHost.Width = Math.Max(PageScroll.ViewportWidth, MinPageWidth);
    }
}
