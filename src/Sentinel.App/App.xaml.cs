using System.IO;
using System.Security.Principal;
using System.Windows;
namespace Sentinel.App;

public partial class App : System.Windows.Application
{
    static readonly string OpenRequest = @"Local\USB-Sentinel-Show-" + WindowsIdentity.GetCurrent().User!.Value;
    internal static bool ShowRequested()
    {
        try
        {
            if (!EventWaitHandle.TryOpenExisting(OpenRequest, out var signal)) return false;
            using (signal) return signal.WaitOne(0);
        }
        catch (UnauthorizedAccessException) { return false; }
    }
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "USBSentinelAudit","audit.lock");
        if (e.Args.Length == 0 && File.Exists(path))
        {
            try { using var probe = File.OpenRead(path); }
            catch (IOException)
            {
                // A second desktop launch can only request that the tray window be shown.
                using var request = new EventWaitHandle(true,EventResetMode.AutoReset,OpenRequest);
                for (int i=0;i<30;i++)
                {
                    Thread.Sleep(100);
                    if (!request.WaitOne(0)) { Shutdown(); return; }
                    request.Set();
                }
            }
        }
        var window = new MainWindow(e.Args);
        MainWindow = window;
        window.Show();
    }
}
