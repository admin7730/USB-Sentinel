using Microsoft.Web.WebView2.Core;
using System.IO;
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
                    vault = new Vault(folder);
                    vault.State.Rules.RemoveAll(g => g.Once);
                    manager = new Manager(vault.State);
                    manager.Log("Started");
                }
                manager!.Scan(await Task.Run(Inventory.Scan));
                if (manager.Events.Count > 0 || manager.CatalogDirty) Save();
                view = manager.Snapshot(vault.Recent.ToArray());
            }
            Post(new
            {
                type = "view",
                view,
                installed = false, active = session != null,
                admin,
                defender,
                openKeys, openRecovery,
                eligible = view.Findings.Where(f => Policy.Eligible(f.Device)).Select(f => f.Device.Fingerprint)
            });
            openKeys = openRecovery = false;
        }
        catch (Exception ex) { view = null; Post(new { type = "error", reason = ex.GetType().Name, installed = false, admin }); }
        finally { scanLock.Release(); }
    }
    bool relaunching;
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
            if (op == "Ready")
            {
                ready = true; await Scan(); if (!capture) timer.Start(); return;
            }
            if (op == "Stop" && session != null) { session.Cancel(); return; }
            if (op == "Refresh" && !busy) { await Scan(); return; }
            if (op == "Theme") { Theme(Get("value") == "light", Get("extra") == "acrylic"); return; }
            if (capture || busy || !ready) return;
            if (op == "Exit") { Close(); return; }
            if (op == "AdminKeys" && !admin)
            {
                // Only the explicit management button can request an elevated copy.
                // Never forward credentials, device identifiers or arbitrary command lines.
                busy = true; timer.Stop();
                await scanLock.WaitAsync();
                try
                {
                    vault?.Dispose(); vault = null; manager = null;
                    using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                        Environment.ProcessPath!, Get("page") == "5" ? "--recovery" : "--keys")
                    { UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory });
                    if (child != null) { relaunching = true; Close(); return; }
                }
                catch (System.ComponentModel.Win32Exception) { Post(new { type = "result", status = "Cancelled" }); }
                finally { scanLock.Release(); if (!closing) { busy = false; timer.Start(); } }
                if (!closing) await Scan();
                return;
            }
            busy = true;
            await System.Windows.Threading.Dispatcher.Yield();
            await scanLock.WaitAsync(); scanLock.Release();
            try
            {
                string value = Get("value"), extra = Get("extra"), note = Get("note");
                if (op == "Check")
                {
                    var check = await Readiness.Check(); Post(new { type = "readiness", check }); return;
                }
                if (view == null) throw new InvalidOperationException();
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
                if (op is not ("Enroll" or "Recover" or "Grant" or "Remove" or "Audit" or "Off" or "Protect")) return;
                var state = vault!.State;
                var identity = new Identity(state, new WindowsAuthenticator(Handle));
                string[] List(string key) => obj.TryGetProperty(key,out var element) ?
                    element.EnumerateArray().Select(x=>x.GetString() ?? "").ToArray() : [];
                string? code = null;
                try
                {
                    switch (op)
                    {
                        case "Enroll":
                            code = identity.Enroll(value == "key", List("questions"), List("answers"));
                            break;
                        case "Recover":
                            code = identity.Recover(value, extra, List("answers"), DateTimeOffset.UtcNow);
                            break;
                        case "Protect":
                            await Protect(identity);
                            break;
                        default:
                            identity.Verify();
                            manager!.Scan(await Task.Run(Inventory.Scan));
                            manager.Change(op, value, extra, note);
                            break;
                    }
                    if (code != null) manager!.Log(op);
                    Save();
                }
                catch
                {
                    if (manager != null) { manager.Log("VerificationOrActionFailed", op, "Warning"); Save(); }
                    throw;
                }
                if (code != null) RecoveryCard.Show(this, code);
                Post(new { type = "result", status = "OK", op });
                if (!closeAfterRestore) await Scan();
            }
            finally { busy = false; Post(new { type = "done" }); if (closeAfterRestore) Close(); }
        }
        catch (Exception ex) { Post(new { type = "result", status = ex is COMException ? "Cancelled" : ex is InvalidOperationException or IOException ? ex.Message : ex.GetType().Name }); }
    }
}
