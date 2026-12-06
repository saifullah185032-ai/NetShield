using System.IO;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using NetShield.Infrastructure;

namespace NetShield.Desktop;

/// <summary>
/// Turns the self-contained HTML report into a PDF using the Microsoft Edge WebView2 runtime that Windows already ships
/// (no PDF library, so no PDF-library licence question). The report's own print CSS controls the page breaks.
/// Needs the WebView2 runtime (present on Windows 11 and on any PC with current Microsoft Edge); if it is missing the caller
/// shows a clear message and the HTML report can still be printed to PDF from any browser.
/// Must be called on the UI thread.
/// </summary>
internal static class PdfExporter
{
    public static async Task<bool> HtmlFileToPdfAsync(string htmlPath, string pdfPath)
    {
        // A per-user data folder: the default (next to the executable) is not writable when installed under Program Files.
        var userDataFolder = Path.Combine(AppPaths.DataDirectory, "webview2");

        var window = new Window
        {
            Width = 900, Height = 700, ShowInTaskbar = false, WindowStyle = WindowStyle.None,
            ShowActivated = false, Left = -20000, Top = -20000, Opacity = 0,
        };
        var web = new WebView2();
        window.Content = web;
        window.Show();
        try
        {
            var environment = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
            await web.EnsureCoreWebView2Async(environment);

            var navigated = new TaskCompletionSource<bool>();
            web.CoreWebView2.NavigationCompleted += (_, e) => navigated.TrySetResult(e.IsSuccess);
            web.CoreWebView2.Navigate(new Uri(htmlPath).AbsoluteUri);

            var finished = await Task.WhenAny(navigated.Task, Task.Delay(TimeSpan.FromSeconds(30)));
            if (finished != navigated.Task || !await navigated.Task) return false;

            var settings = environment.CreatePrintSettings();
            settings.ShouldPrintBackgrounds = true;
            settings.ShouldPrintHeaderAndFooter = false;
            settings.MarginTop = 0.5;
            settings.MarginBottom = 0.5;
            settings.MarginLeft = 0.5;
            settings.MarginRight = 0.5;

            return await web.CoreWebView2.PrintToPdfAsync(pdfPath, settings);
        }
        finally
        {
            web.Dispose();
            window.Close();
        }
    }
}
