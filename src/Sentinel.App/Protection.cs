using Sentinel.NativeLab;
using System.Security.Principal;
using System.Windows;
namespace Sentinel.App;

public partial class MainWindow
{
    NativeUsbPolicy? livePlan;
    bool Active => PolicySession.Active;
    Notice? incident;
    StorageGuard? guard;
    CancellationTokenSource? guardStop;
    readonly Queue<(StorageGuard Guard, Device Device, EjectResult Result)> results = new();
    readonly Queue<(string Kind,string Detail,string Level)> alerts = new();
    bool verifiedPolicy = true;

    // Only the administrator copy started by the current click can consume this handoff.
    static string Handoff(string action, Guid nonce) =>
        @"Local\USB-Sentinel-" + action + "-" + WindowsIdentity.GetCurrent().User!.Value + "-" + nonce.ToString("N");
    static string? AcceptHandoff(string[] args)
    {
        if (args is not [var flag, var id] || !Guid.TryParseExact(id, "N", out var nonce)) return null;
        var action = flag switch { "--continue-enable" => "Protect", "--continue-disable" => "Unprotect", _ => null };
        if (action == null) return null;
        if (!EventWaitHandle.TryOpenExisting(Handoff(action, nonce), out var signal)) return null;
        using (signal)
        {
            if (!signal.WaitOne(0)) return null;
            if (!EventWaitHandle.TryOpenExisting(Handoff(action, nonce)+"-Ack", out var ack)) return null;
            using (ack) ack.Set();
            return action;
        }
    }

    async Task Elevate(string action, bool recovery)
    {
        busy = true;
        timer.Stop();
        await scanLock.WaitAsync();
        try
        {
            var nonce = Guid.NewGuid();
            bool handoff = action is "Protect" or "Unprotect";
            using var signal = new EventWaitHandle(handoff, EventResetMode.AutoReset, Handoff(action, nonce));
            using var ack = new EventWaitHandle(false, EventResetMode.ManualReset, Handoff(action, nonce)+"-Ack");
            var arguments = action switch
            {
                "Protect" => "--continue-enable " + nonce.ToString("N"),
                "Unprotect" => "--continue-disable " + nonce.ToString("N"),
                _ => recovery ? "--recovery" : "--keys"
            };
            vault?.Dispose(); vault = null; manager = null;
            var info = new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, arguments)
                { UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory };
            using var child = await Task.Run(() => System.Diagnostics.Process.Start(info));
            if (child != null)
            {
                if (handoff)
                {
                    // Keep the signal alive until the new instance acknowledges receipt.
                    await Task.Run(() => ack.WaitOne(TimeSpan.FromSeconds(8)));
                }
                relaunching = true;
                Close();
            }
        }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            Post(new { type = "result", status = "Cancelled" });
        }
        finally
        {
            scanLock.Release();
            if (!closing)
            {
                busy = false;
                timer.Start();
                Post(new { type = "done" });
                await Scan();
            }
        }
    }

    async Task Protect()
    {
        var state = vault!.State;
        var plan = await Task.Run(() =>
        {
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22621))
                throw new InvalidOperationException("需要 Windows 11 22H2 或更高版本。");
            using var edition = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            using var driver = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSentinelPortGate");
            if (driver != null || edition?.GetValue("EditionID") is not ("Professional" or "Enterprise" or "Education"))
                throw new InvalidOperationException("需要未安装 PortGate 的 Windows 专业版、企业版或教育版。");
            NativeUsbPolicy Read() => NativeUsbPolicy.Prepare(state, Inventory.Scan(), DateTimeOffset.UtcNow);
            var expected = Read();
            PolicySession.Enable(expected, Read, receipt =>
            {
                state.PolicyReceipt = receipt;
                Save();
            });
            return expected;
        });
        livePlan = plan;
        StartGuard(plan);
        state.Mode = Mode.On;
        verifiedPolicy = true;
        manager!.Log("PolicyWritten");
        Post(new { type = "active", active = true });
    }

    async Task Unprotect(Identity identity, CancellationToken token)
    {
        await PolicySession.Disable(identity, token);
        livePlan = null;
        vault!.State.PolicyReceipt = null;
        vault.State.Mode = Mode.Off;
        ClearGuard();
        verifiedPolicy = true;
        manager!.Log("PolicyRemoved");
        Post(new { type = "active", active = false });
    }

    void StartGuard(NativeUsbPolicy plan, Device[]? alreadyPresent = null)
    {
        ClearGuard();
        guard = new StorageGuard(plan);
        if (alreadyPresent != null) guard.RememberPresent(alreadyPresent);
        guardStop = new CancellationTokenSource();
        timer.Interval = TimeSpan.FromMilliseconds(900);
    }

    void ClearGuard()
    {
        guardStop?.Cancel();
        guardStop?.Dispose();
        guardStop = null;
        guard = null;
        results.Clear();
        alerts.Clear();
        incident = null;
        response.Clear();
        timer.Interval = TimeSpan.FromSeconds(2);
    }

    async Task SafeRemove(StorageGuard owner, NativeUsbPolicy plan, Device device, CancellationToken token)
    {
        EjectResult outcome;
        try { outcome = await Task.Run(() => Inventory.RequestSafeRemoval(plan,device,token),token); }
        catch { outcome = EjectResult.Failed; }
        if (guard == owner && !token.IsCancellationRequested)
        {
            results.Enqueue((owner,device,outcome));
            QueueScan();
        }
    }

    async Task MonitorDevices(Device[] devices, bool saveEvents = true)
    {
        if (guard is not { } owner || livePlan is not { } plan || guardStop == null || !Active ||
            capture || sessionEnding || closing) return;
        var token = guardStop.Token;
        if (!verifiedPolicy)
        {
            response.Clear();
            return;
        }
        while (results.TryDequeue(out var result))
        {
            if (result.Guard == owner && owner.Complete(result.Device,result.Result))
                alerts.Enqueue(("Eject" + result.Result,result.Device.Fingerprint[..12],
                    result.Result == EjectResult.Accepted ? "Info" : "Warning"));
        }
        var update = await Task.Run(() => owner.Observe(devices, PolicySession.Intact(), Inventory.Connected));
        if (token.IsCancellationRequested || owner != guard || closing || !Active) return;
        if (!PolicySession.Intact()) { response.Clear(); return; }

        foreach (var d in update.Requests)
        {
            alerts.Enqueue(("EjectRequested",d.Fingerprint[..12],"Warning"));
            _ = SafeRemove(owner,plan,d,token);
        }
        var notice = update.Notice;
        response.Apply(notice);
        if (notice != incident && (notice.Devices != 0 || incident != null))
        {
            if (notice.Devices == 0) alerts.Enqueue(("PortClear","","Info"));
            else if (incident?.Devices != notice.Devices || incident.Started != notice.Started)
                alerts.Enqueue((notice.Started ? "CoverageGap" : "UnexpectedUsb",notice.Devices.ToString(),"Warning"));
        }
        incident = notice;
        if (saveEvents && manager != null)
            while (alerts.TryDequeue(out var entry)) manager.Log(entry.Kind,entry.Detail,entry.Level);
    }
}

