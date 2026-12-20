using Microsoft.Web.WebView2.Core;
using System.IO;
using Sentinel.NativeLab;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;

namespace Sentinel.App;

public partial class MainWindow
{
    async Task Scan()
    {
        if (closing || !await scanLock.WaitAsync(0)) return;
        try
        {
            if (capture) view = Preview.View();
            else
            {
                if (vault == null)
                {
                    vault = await Task.Run(() => new Vault(folder));
                    vault.State.Rules.RemoveAll(g => g.Once);
                    manager = new Manager(vault.State);
                    manager.Log("Started");
                }
                var devices = await Task.Run(Inventory.Scan);
                if (closing) return;
                if (!Active && PolicySession.HasResidualPolicy())
                {
                    livePlan = PolicySession.Resume(vault.State, vault.Recent, devices);
                    if (livePlan != null)
                    {
                        StartGuard(livePlan, devices);
                        manager!.Log("PolicyResumed");
                    }
                }
                verifiedPolicy = Active ? livePlan != null && PolicySession.Intact() : !PolicySession.HasResidualPolicy();
                vault.State.Mode = Active && verifiedPolicy ? Mode.On : Mode.Off;
                manager!.Scan(devices);
                await MonitorDevices(devices);
                if (closing) return;
                if (manager.Events.Count > 0 || manager.CatalogDirty) await Task.Run(Save);
                view = manager.Snapshot(vault.Recent.ToArray());
            }
            Post(new
            {
                type = "view",
                view,
                installed = false, active = Active, verifiedPolicy,
                admin,
                defender,
                openKeys, openRecovery,
                eligible = view.Findings.Where(f => Policy.Eligible(f.Device)).Select(f => f.Device.Fingerprint)
            });
            if (!capture)
            {
                var status = !verifiedPolicy ? "待核实" : Active ? "防护开" : "防护关";
                Title = "USB 哨兵   ·   " + status;
                if (tray != null) tray.Text = Title;
            }
            openKeys = openRecovery = false;
        }
        catch (Exception)
        {
            Post(new { type = view == null ? "error" : "stale", active = Active, admin });
        }
        finally { scanLock.Release(); }
    }
    string lastPreviewAction = "";
    bool relaunching;
    CancellationTokenSource? signing;
    void Stage(string stage) => Post(new { type = "verification", stage });
    void CancelVerification()
    {
        if (signing == null || signing.IsCancellationRequested) return;
        Stage("cancel");
        _ = signing.CancelAsync();
    }
    void Save()
    {
        try { vault!.Save(manager!.Events); manager.CatalogDirty = false; }
        catch { vault?.Dispose(); vault = null; manager = null; throw; }
    }
    async void Receive(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (closing || args.Source != Page || Web.Source != Page) return;
        try
        {
            using var doc = JsonDocument.Parse(args.WebMessageAsJson);
            var obj = doc.RootElement;
            string Get(string key) => obj.TryGetProperty(key, out var v) ? v.GetString() ?? "" : "";
            string op = Get("op");
            if (op == "CancelVerification" && !capture) { CancelVerification(); return; }
            if (op == "Ready" && !ready)
            {
                ready = true;
                await Scan();
                if (!capture) timer.Start();
                if (continuation == null || view == null || capture) return;
                op = continuation;
                continuation = null;
                if (!verifiedPolicy || (op == "Unprotect") != Active) return;
                Post(new { type = op == "Protect" ? "enabling" : "disabling" });
            }
            if (op == "Refresh" && !busy) { await Scan(); return; }
            if (op == "Theme") { Theme(Get("value") == "light", Get("extra") == "acrylic"); return; }
            if (capture) { lastPreviewAction = op; return; }
            if (busy || !ready) return;
            if (op == "Exit") { Close(); return; }
            if (Active && op is ("Grant" or "Remove" or "Enroll"))
            {
                Post(new { type = "result", status = "请先关闭防护再修改设置。" });
                return;
            }
            if ((op is "Protect" or "Unprotect") && (!verifiedPolicy || (op == "Unprotect") != Active))
            {
                Post(new { type = "result", status = "防护状态已变化，请重新核对。" });
                await Scan();
                return;
            }
            if (!admin && (op == "AdminKeys" || (op is "Protect" or "Unprotect") && view?.Enrolled == true))
            {
                await Elevate(op, Get("page") == "5");
                return;
            }
            busy = true;
            await System.Windows.Threading.Dispatcher.Yield();
            try
            {
                if (!await scanLock.WaitAsync(TimeSpan.FromSeconds(8))) throw new IOException("设备扫描还没有完成，请稍后再试。");
                scanLock.Release();
                string value = Get("value"), extra = Get("extra"), note = Get("note");
                if (op == "Check")
                {
                    var check = await Readiness.Check(); Post(new { type = "readiness", check }); return;
                }
                if (view == null || vault == null) throw new InvalidOperationException("档案加载中，请稍后再试。");
                if (op == "Export")
                {
                    if (value is not ("CSV" or "JSON" or "TXT")) return;
                    var save = new Microsoft.Win32.SaveFileDialog { FileName = "Sentinel-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "." + value.ToLowerInvariant(), Filter = value + "|*." + value.ToLowerInvariant() };
                    var rows = view.Events;
                    if (save.ShowDialog(this) == true)
                    {
                        var selected = obj.GetProperty("indices").EnumerateArray().Select(x => x.GetInt32()).ToHashSet();
                        File.WriteAllText(save.FileName, Report.Export(rows.Where((_, i) => selected.Contains(i)).ToArray(), value), new UTF8Encoding(true));
                        Post(new { type = "result", status = "Saved" });
                    }
                    return;
                }
                if (!admin) { Post(new { type = "result", status = "Admin" }); return; }
                if (op is not ("Enroll" or "Recover" or "Grant" or "Remove" or "Protect" or "Unprotect")) return;
                var state = vault!.State;
                using var source = new CancellationTokenSource();
                if (op != "Protect") signing = source;
                string stage = "prepare";
                var token = source.Token;
                void ReportStep(string step)
                {
                    stage = step;
                    Dispatcher.BeginInvoke(new Action(() =>
                    {
                        if (signing == source && !source.IsCancellationRequested) Stage(step);
                    }));
                }
                Identity IdentityForAction() => new(state, new WindowsAuthenticator(Handle, token, ReportStep), token);
                if (op != "Protect") Stage(stage);
                string[] List(string key) => obj.TryGetProperty(key,out var element) ?
                    element.EnumerateArray().Select(x=>x.GetString() ?? "").ToArray() : [];
                var identity = op == "Protect" ? null : IdentityForAction();
                string? code = null;
                try
                {
                    switch (op)
                    {
                        case "Enroll":
                            var questions = List("questions");
                            var answers = List("answers");
                            code = await IdentityWork.Run(() => identity!.Enroll(value == "key", questions, answers), token);
                            break;
                        case "Recover":
                            var responseAnswers = List("answers");
                            code = await IdentityWork.Run(() => identity!.Recover(value, extra, responseAnswers, DateTimeOffset.UtcNow), token);
                            break;
                        case "Protect":
                            await Protect();
                            break;
                        case "Unprotect":
                            await Unprotect(identity!, token);
                            break;
                        default:
                            await IdentityWork.Verify(identity!, token);
                            manager!.Scan(await Task.Run(Inventory.Scan));
                            token.ThrowIfCancellationRequested();
                            manager.Change(op, value, extra, note);
                            break;
                    }
                    signing = null;
                    if (op != "Protect") Stage("save");
                    if (code != null) manager!.Log(op);
                    await Task.Run(Save);
                }
                catch (Exception failure)
                {
                    signing = null;
                    if (manager != null)
                    {
                        manager.Log("VerificationOrActionFailed", $"{op}/{stage}/{failure.HResult:X8}", "Warning");
                        await Task.Run(Save);
                    }
                    throw;
                }
                if (code != null)
                {
                    Stage("card");
                    Show();
                    if (WindowState == System.Windows.WindowState.Minimized) WindowState = System.Windows.WindowState.Normal;
                    Activate();
                    RecoveryCard.Show(this, code);
                }
                await Scan();
                Post(new { type = "result", status = "OK", op });
            }
            finally { signing = null; busy = false; Post(new { type = "done" }); }
        }
        catch (Exception ex) { Post(new { type = "result", status = ex is OperationCanceledException || ex.HResult == unchecked((int)0x800704C7) ? "Cancelled" :
            ex is COMException ? "Windows 验证未通过，请重试。" :
            ex is System.ComponentModel.Win32Exception ? "Windows 未允许更改设备策略。" :
            ex is InvalidOperationException ? ex.Message : ex is IOException ? "无法确认更改，请检查设备策略和本地档案。" :
            ex is UnauthorizedAccessException or TimeoutException or ArgumentException ? ex.GetType().Name : "操作未完成，请重试。" }); }
    }
}
