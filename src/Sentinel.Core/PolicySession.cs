using Sentinel;

namespace Sentinel.NativeLab;

internal sealed record Value(string Subkey, string Name, object Data);
internal sealed class PolicyImage
{
    public const string Allow = "AllowInstanceIDs", Deny = "DenyDeviceIDs";
    public static readonly string[] Children = [Allow, Deny];
    public readonly Value[] Values;
    public PolicyImage(NativeUsbPolicy policy)
    {
        static IEnumerable<Value> Entries(string path, string[] list) =>
            list.Select((s, i) => new Value(path, (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), s));
        Values = [
            new("", "SentinelNativeLease", Guid.NewGuid().ToString("N")),
            new("", "AllowDenyLayered", 1),
            new("", Allow, 1),
            new("", "DenyDeviceIDsRetroactive", 0),
            new("", Deny, 1),
            .. Entries(Allow, policy.Instances),
            .. Entries(Deny, policy.DeniedIds)
        ];
    }
    public bool Matches(IEnumerable<Value> current) =>
        current.ToHashSet().SetEquals(Values);
}

internal interface IRestrictions
{
    bool Absent();
    void InstallIfAbsent(PolicyImage plan);
    bool Exact(PolicyImage plan);
    void RemoveIfExact(PolicyImage plan);
}

public static class PolicySession
{
    // A blocked hub query must never keep the policy alive on its own.
    internal static Device[]? ScanWithin(Task<Device[]> scan, TimeSpan remaining, CancellationToken stop)
    {
        if (remaining <= TimeSpan.Zero || stop.IsCancellationRequested) return null;
        try { return scan.WaitAsync(remaining, stop).GetAwaiter().GetResult(); }
        catch (TimeoutException) { return null; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return null; }
    }

    public static async Task Run(NativeUsbPolicy before, Func<NativeUsbPolicy> authenticateAndRescan,
        Func<Func<bool>,Task> observe)
    {
        Organization.Check();
        await Execute(new WindowsRestrictions(), before, authenticateAndRescan, observe);
    }
    internal static async Task Execute(IRestrictions store, NativeUsbPolicy before, Func<NativeUsbPolicy> authenticateAndRescan,
        Func<Func<bool>,Task> observe)
    {
        if (!store.Absent()) throw new InvalidOperationException("已有设备安装策略目录，不接管现有策略。");
        var after = authenticateAndRescan();
        if (!before.SameAs(after)) throw new InvalidOperationException("认证期间设备或授权发生变化。");
        var image = new PolicyImage(after);
        store.InstallIfAbsent(image);
        try
        {
            if (!store.Exact(image)) throw new IOException("策略回读与预期不符。");
            await observe(() => store.Exact(image));
        }
        finally
        {
            store.RemoveIfExact(image);
            if (!store.Absent()) throw new IOException("未能核实临时策略已撤回。请核对隔离机。");
        }
    }
}

