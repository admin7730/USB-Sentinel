using Microsoft.Web.WebView2.Core;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace Sentinel.App;

public partial class MainWindow : Window
{
    const string Page = "https://sentinel.invalid/index.html";
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    readonly SemaphoreSlim scanLock = new(1);
    readonly string folder;
    readonly bool capture, admin;
    bool closing, busy, ready, openKeys;
    bool openRecovery;
    Forms.NotifyIcon? tray;
    Vault? vault;
    Manager? manager;
    CancellationTokenSource? session;
    readonly SessionResponse response = new();
    bool closeAfterRestore;
    View? view;
    string defender = "…";
    CoreWebView2 Web => Browser.CoreWebView2;
    nint Handle => new WindowInteropHelper(this).Handle;
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(nint hwnd, int key, ref int value, int size);
    public MainWindow(string[] args)
    {
        capture = args is ["--render", _];
        openKeys = args is ["--keys"]; openRecovery = args is ["--recovery"];
        folder = capture ? Path.GetFullPath(args[1]) : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "USBSentinelAudit");
        admin = !capture && new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        InitializeComponent();
        Browser.DefaultBackgroundColor = System.Drawing.Color.FromArgb(16, 27, 43);
        if (capture) { ShowInTaskbar = false; ShowActivated = false; Left = -10000; Top = -10000; WindowStartupLocation = WindowStartupLocation.Manual; }
        Loaded += Start;
        Closing += (_, e) =>
        {
            if (session != null) { e.Cancel = true; closeAfterRestore = true; session.Cancel(); }
            else if (busy && !relaunching) e.Cancel = true;
        };
        Closed += async (_, _) =>
        {
            closing = true; timer.Stop(); tray?.Dispose(); Browser.Dispose();
            await scanLock.WaitAsync(); vault?.Dispose(); scanLock.Release();
        };
        StateChanged += (_, _) => { if (WindowState == WindowState.Minimized && tray != null) Hide(); };
        timer.Tick += async (_, _) => { if (!busy && ready) await Scan(); };
    }
    void CloseWindow(object sender, RoutedEventArgs e) => Close();
    void HideWindow(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    void ZoomWindow(object sender, RoutedEventArgs e) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    void Theme(bool light, bool acrylic)
    {
        Background = new System.Windows.Media.SolidColorBrush(light ? System.Windows.Media.Color.FromRgb(245,245,247) : System.Windows.Media.Color.FromRgb(9,10,12));
        int dark = light ? 0 : 1, material = acrylic ? 3 : 2;
        DwmSetWindowAttribute(Handle, 20, ref dark, 4);
        DwmSetWindowAttribute(Handle, 38, ref material, 4);
    }
    void Post(object data)
    {
        if (!closing && ready) Web.PostWebMessageAsJson(JsonSerializer.Serialize(data));
    }
    async void Start(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(folder);
            Theme(false, false);
            if (!capture)
            {
                tray = new() { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Shield, Text = "USB Sentinel", Visible = true };
                tray.MouseClick += (_, a) => Dispatcher.Invoke(() =>
                {
                    Show(); WindowState = WindowState.Normal; Activate();
                    if (a.Button == Forms.MouseButtons.Right) Post(new { type = "menu" });
                });
            }
            if (!capture) _ = ReadDefender();
            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(folder, admin ? "WebViewAdmin" : "WebView"));
            await Browser.EnsureCoreWebView2Async(env);
            var settings = Web.Settings;
            settings.AreDevToolsEnabled = false; settings.AreDefaultContextMenusEnabled = false;
            settings.AreBrowserAcceleratorKeysEnabled = false; settings.IsStatusBarEnabled = false;
            settings.IsPasswordAutosaveEnabled = false; settings.IsGeneralAutofillEnabled = false;
            settings.AreHostObjectsAllowed = false; settings.IsZoomControlEnabled = false;
            Web.NavigationStarting += (_, a) => a.Cancel = a.Uri != Page;
            Web.NewWindowRequested += (_, a) => a.Handled = true;
            Web.PermissionRequested += (_, a) => a.State = CoreWebView2PermissionState.Deny;
            Web.DownloadStarting += (_, a) => a.Cancel = true;
            Web.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
            Web.WebResourceRequested += (_, a) =>
            {
                var (file, mime) = a.Request.Uri switch
                {
                    Page => ("index.html", "text/html; charset=utf-8"),
                    "https://sentinel.invalid/app.js" => ("app.js", "text/javascript; charset=utf-8"),
                    "https://sentinel.invalid/app.css" => ("app.css", "text/css; charset=utf-8"),
                    _ => ("", "")
                };
                Stream? stream = typeof(MainWindow).Assembly.GetManifestResourceStream("ui." + file);
                a.Response = stream == null ? env.CreateWebResourceResponse(null, 403, "Denied", "") :
                    env.CreateWebResourceResponse(stream, 200, "OK", "Content-Type: " + mime + "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff");
            };
            Web.WebMessageReceived += Receive;
            Web.Navigate(Page);
            if (capture) await CapturePages();
        }
        catch (Exception ex)
        {
            Browser.Visibility = Visibility.Collapsed;
            Fallback.Text = "USB 哨兵  ·  界面加载失败，请检查 WebView2 运行时。  " + ex.GetType().Name;
            if (capture) { File.WriteAllText(Path.Combine(folder, "render-error.txt"), ex.ToString()); Environment.ExitCode = 1; Close(); }
        }
    }
    async Task ReadDefender()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -Command \"(Get-MpComputerStatus).AMRunningMode\"")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true });
            defender = (await p!.StandardOutput.ReadToEndAsync()).Trim();
        }
        catch { defender = "?"; }
    }
    async Task CapturePages()
    {
        for (int i = 0; i < 180 && await Web.ExecuteScriptAsync("!!document.querySelector('[data-loaded]')") != "true"; i++) await Task.Delay(100);
        if (view == null) throw new InvalidDataException(await Web.ExecuteScriptAsync("document.body.innerText.slice(0,250)"));
        for (int i = 0; i < 12; i++)
        {
            await Web.ExecuteScriptAsync($"window.dispatchEvent(new CustomEvent('preview',{{detail:{i}}}))");
            await Task.Delay(550);
            if (await Web.ExecuteScriptAsync("!!document.querySelector('[data-loaded]')") != "true") throw new InvalidDataException("Page " + i);
            using var file = File.Create(Path.Combine(folder, i + ".png"));
            await Web.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, file);
        }
        var checks = Path.Combine(folder, "interactions"); Directory.CreateDirectory(checks);
        async Task Preview(int page)
        {
            await Web.ExecuteScriptAsync($"window.dispatchEvent(new CustomEvent('preview',{{detail:{page}}}))");
            await Task.Delay(450);
        }
        async Task Click(string query, string name)
        {
            var action = await Web.ExecuteScriptAsync("(()=>{let el=document.querySelector('" + query + "');if(!el)return false;el.click();return true})()");
            await Task.Delay(750);
            using var image = File.Create(Path.Combine(checks, name + ".png"));
            await Web.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, image);
            var state = await Web.ExecuteScriptAsync("JSON.stringify({menus:document.querySelectorAll('[role=menuitem]').length,options:document.querySelectorAll('[role=option]').length,dialogs:document.querySelectorAll('[role=dialog]').length,light:!document.documentElement.classList.contains('dark'),webgl:!!document.createElement('canvas').getContext('webgl2')})");
            File.AppendAllText(Path.Combine(checks, "checks.txt"), name + " " + action + " " + state + Environment.NewLine);
        }
        await Preview(8);
        await Click(".preferences .setting:nth-child(2) [role=switch]", "roots");
        await Click("[role=switch]", "theme");
        await Preview(1);
        await Click(".filter [role=combobox]", "filter");
        await Preview(6);
        await Click(".toolbar [aria-haspopup=menu]", "export");
        await Preview(0);
        await Click(".register", "enroll");
        await Preview(3);
        await Click("button.more", "menu");
        Close();
    }
}

