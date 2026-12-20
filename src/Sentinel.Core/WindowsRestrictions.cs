using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Sentinel.NativeLab;

// The test build uses a unique HKCU fixture. No service, GPO
// file edits, device disable calls, GP refresh, re-enumeration or driver deployment.
internal sealed class WindowsRestrictions : IRestrictions
{
#if REGISTRY_FIXTURE
    internal static readonly string Path = @"Software\SentinelTest-" + Guid.NewGuid().ToString("N");
    static readonly nint Machine = unchecked((int)0x80000001);
    static RegistryKey Hive => Registry.CurrentUser;
#else
    const string Path = @"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
    static readonly nint Machine = unchecked((int)0x80000002);
    static RegistryKey Hive => Registry.LocalMachine;
#endif
    const int KeyRead = 0x20019, KeyWrite = 0x20006, View64 = 0x0100;
    const int Volatile = 1, Created = 1;

    [DllImport("KtmW32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateTransaction(nint attributes, nint guid, int options, int level,
        int flags, int timeout, string description);
    [DllImport("KtmW32.dll", SetLastError = true)]
    static extern bool CommitTransaction(SafeFileHandle tx);
    [DllImport("KtmW32.dll", SetLastError = true)]
    static extern bool RollbackTransaction(SafeFileHandle tx);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegCreateKeyTransactedW(nint root, string path, int reserved, nint cls, int options,
        int access, nint attributes, out SafeRegistryHandle key, out int disposition, SafeFileHandle tx, nint extended);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyTransactedW(nint root, string path, int options, int access,
        out SafeRegistryHandle key, SafeFileHandle tx, nint extended);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegDeleteKeyTransactedW(nint root, string path, int access, int reserved, SafeFileHandle tx, nint extended);

    static void Check(int error)
    {
        if (error != 0) throw new Win32Exception(error);
    }
    static void Transaction(Action<SafeFileHandle> operation)
    {
        using var tx = CreateTransaction(0, 0, 0, 0, 0, 15000, "USB Sentinel temporary installation restrictions");
        if (tx.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            operation(tx);
            if (!CommitTransaction(tx)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        catch
        {
            RollbackTransaction(tx);
            throw;
        }
    }
    static string Full(string subkey) => subkey == "" ? Path : Path + "\\" + subkey;
    static RegistryKey? ReadKey(string subkey, SafeFileHandle? tx)
    {
        if (tx == null) return Hive.OpenSubKey(Full(subkey));
        int error = RegOpenKeyTransactedW(Machine, Full(subkey), 0, View64 | KeyRead | KeyWrite, out var key, tx, 0);
        if (error == 2) return null;
        Check(error);
        return RegistryKey.FromHandle(key, RegistryView.Registry64);
    }
    internal static Guid? ReadLeaseId()
    {
        using var root = ReadKey("", null);
        return Guid.TryParseExact(root?.GetValue("SentinelNativeLease") as string, "N", out var id)
            && id != Guid.Empty ? id : null;
    }
    internal static bool HasMarker()
    {
        using var root = ReadKey("", null);
        return root?.GetValue("SentinelNativeLease") != null;
    }
    public bool Absent()
    {
        using var root = ReadKey("", null);
        return root == null;
    }
    static bool Matches(PolicyImage image, SafeFileHandle? tx)
    {
        List<Value> found = [];
        foreach (var name in PolicyImage.Children.Prepend(""))
        {
            using var key = ReadKey(name, tx);
            if (key == null) return false;
            var children = name == "" ? PolicyImage.Children : Array.Empty<string>();
            if (!key.GetSubKeyNames().ToHashSet().SetEquals(children)) return false;
            foreach (var value in key.GetValueNames())
            {
                if (key.GetValueKind(value) is not (RegistryValueKind.DWord or RegistryValueKind.String)) return false;
                var data = key.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (data == null) return false;
                found.Add(new(name, value, data));
            }
        }
        return image.Matches(found);
    }
    public bool Exact(PolicyImage image) => Matches(image, null);
    public void InstallIfAbsent(PolicyImage plan) => Transaction(tx =>
    {
        foreach (var name in PolicyImage.Children.Prepend(""))
        {
            Check(RegCreateKeyTransactedW(Machine, Full(name), 0, 0, Volatile,
                KeyRead | KeyWrite | View64, 0, out var raw, out int disposition, tx, 0));
            using var key = RegistryKey.FromHandle(raw, RegistryView.Registry64);
            if (disposition != Created) throw new InvalidOperationException("检测到现有设备限制，已取消写入。");
            foreach (var v in plan.Values.Where(v => v.Subkey == name))
                key.SetValue(v.Name, v.Data, v.Data is int ? RegistryValueKind.DWord : RegistryValueKind.String);
        }
        if (!Matches(plan, tx)) throw new IOException("临时策略事务核对失败。");
    });
    public void RemoveIfExact(PolicyImage plan) => Transaction(tx =>
    {
        if (!Matches(plan, tx)) throw new IOException("策略已被外部修改，停止自动删除。请核对设备安装策略。");
        foreach (var name in PolicyImage.Children.Append(""))
            Check(RegDeleteKeyTransactedW(Machine, Full(name), View64, 0, tx, 0));
    });
}

