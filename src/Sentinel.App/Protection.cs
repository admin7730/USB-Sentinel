using Sentinel.NativeLab;
using System.Diagnostics;
using System.IO;
using System.Windows;
namespace Sentinel.App;

public partial class MainWindow
{
    async Task Protect(Identity identity)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22621)) throw new InvalidOperationException("需要 Windows 11 22H2 或更高版本。");
        using var edition = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        using var driver = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSentinelPortGate");
        if (driver != null || edition?.GetValue("EditionID") is not ("Professional" or "Enterprise" or "Education"))
            throw new InvalidOperationException("需要未部署 PortGate 的专业版、企业版或教育版隔离机。");
        var state = vault!.State;
        var original = await Task.Run(Inventory.Scan);
        var plan = NativeUsbPolicy.Prepare(state, original, DateTimeOffset.UtcNow);
        if (MessageBox.Show(this, "仅限有独立输入和可还原快照的隔离机。全机限制 USB 新设备安装约 5 分钟，已安装设备可能仍可用。强制结束进程可能残留策略至完整重启。\n\n已核实内置设备与例外，并确认在隔离机开展测试？",
            "USB 哨兵 · 临时设备策略", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            throw new OperationCanceledException();
        using var stop = new CancellationTokenSource();
        session = stop;
        try
        {
            await PolicySession.Run(plan, () =>
            {
                identity.Verify();
                manager!.Log("Authorized"); Save();
                stop.Token.ThrowIfCancellationRequested();
                return NativeUsbPolicy.Prepare(state, Inventory.Scan(), DateTimeOffset.UtcNow);
            }, async intact =>
            {
                var watch = Stopwatch.StartNew();
                var duration = TimeSpan.FromMinutes(5);
                manager!.Log("PolicyWritten"); Save();
                Post(new { type = "active", active = true });
                string previous = "";
                while (watch.Elapsed < duration && !stop.IsCancellationRequested)
                {
                    if (!intact()) throw new IOException("设备安装策略已变化，请检查隔离机。");
                    var left = duration - watch.Elapsed;
                    if (left <= TimeSpan.Zero) break;
                    var scan = Task.Run(Inventory.Scan);
                    Device[] snapshot;
                    try { snapshot = await scan.WaitAsync(left, stop.Token); }
                    catch (TimeoutException) { break; }
                    catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                    var violation = ConnectionCheck.Assess(plan, snapshot);
                    var signature = string.Join(",", violation.Ids) + "/" + violation.Started;
                    if (signature != previous)
                    {
                        response.Apply(violation, () => stop.Cancel());
                        manager.Log(violation.Ids.Length == 0 ? "PortClear" :
                            violation.Started ? "CoverageGap" : "UnexpectedUsb", violation.Ids.Length.ToString(), "Warning");
                        Save();
                        previous = signature;
                    }
                    try { await Task.Delay(650, stop.Token); }
                    catch (OperationCanceledException) { break; }
                }
            });
            manager!.Log("PolicyRemoved");
        }
        finally
        {
            session = null;
            response.Clear();
            Post(new { type = "active", active = false });
        }
    }
}

