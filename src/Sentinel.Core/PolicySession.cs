using Sentinel;

namespace Sentinel.NativeLab;

public sealed record PolicyReceipt(Guid Id, NativeUsbPolicy Plan);

internal sealed record Value(string Subkey, string Name, object Data);
internal sealed class PolicyImage
{
    public const string Allow = "AllowInstanceIDs", Deny = "DenyDeviceIDs";
    public static readonly string[] Children = [Allow, Deny];
    public readonly Value[] Values;
    public PolicyImage(NativeUsbPolicy policy, Guid? id = null)
    {
        static IEnumerable<Value> Entries(string path, string[] list) =>
            list.Select((s, i) => new Value(path, (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), s));
        Values = [
            new("", "SentinelNativeLease", (id ?? Guid.NewGuid()).ToString("N")),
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
    static readonly object Sync = new();
    sealed record Lease(IRestrictions Store, PolicyImage Image);
    static Lease? current;
    public static bool Active { get { lock (Sync) return current != null; } }
    public static bool HasResidualPolicy() => WindowsRestrictions.HasMarker();
    public static bool Intact()
    {
        lock (Sync) return current is { } lease && lease.Store.Exact(lease.Image);
    }

    // Read-only reconciliation. Never install or remove policy during startup.
    public static PolicyReceipt? Recognize(State state, IEnumerable<Entry> history, Device[] live)
    {
        if (!state.Enrolled || WindowsRestrictions.ReadLeaseId() is not { } id) return null;
        var receipt = state.PolicyReceipt;
        if (receipt != null)
        {
            if (receipt.Id != id) return null;
        }
        else
        {
            // 0.3.2/3 recorded the operation but did not persist its random ID.
            // Require a verified, unclosed journal entry AND the entire reconstructed image.
            var last = history.FirstOrDefault(e => e.Target == "Sentinel" &&
                e.Kind is "PolicyWritten" or "PolicyRemoved" or "PolicyResumed");
            if (last?.Kind != "PolicyWritten") return null;
            try { receipt = new(id, NativeUsbPolicy.Prepare(state, live, DateTimeOffset.UtcNow)); }
            catch (InvalidOperationException) { return null; }
        }
        return new WindowsRestrictions().Exact(new PolicyImage(receipt.Plan, id)) ? receipt : null;
    }

    public static NativeUsbPolicy? Resume(State state, IEnumerable<Entry> history, Device[] live)
    {
        var receipt = Recognize(state, history, live);
        if (receipt == null) return null;
        var lease = new Lease(new WindowsRestrictions(), new PolicyImage(receipt.Plan, receipt.Id));
        lock (Sync)
        {
            if (current != null || !lease.Store.Exact(lease.Image)) return null;
            current = lease;
            state.PolicyReceipt = receipt;
            return receipt.Plan;
        }
    }

    public static void Enable(NativeUsbPolicy before, Func<NativeUsbPolicy> rescan, Action<PolicyReceipt> remember)
    {
        Organization.Check();
        Enable(new WindowsRestrictions(), before, rescan, remember);
    }

    internal static void Enable(IRestrictions store, NativeUsbPolicy before, Func<NativeUsbPolicy> rescan, Action<PolicyReceipt>? remember = null)
    {
        if (!store.Absent()) throw new InvalidOperationException("已有设备安装策略，未更改原有设置。");
        var after = rescan();
        if (!before.SameAs(after)) throw new InvalidOperationException("设备刚发生变化，请稍后再开。");
        var receipt = new PolicyReceipt(Guid.NewGuid(), after);
        var lease = new Lease(store, new PolicyImage(after, receipt.Id));
        lock (Sync)
        {
            if (current != null) throw new InvalidOperationException("已有防护操作正在进行。");
            // Save the ID and exact plan in the encrypted vault before the registry commit.
            // A receipt without an exact registry match never activates anything.
            remember?.Invoke(receipt);
            store.InstallIfAbsent(lease.Image);
            current = lease;
            try
            {
                if (!Intact()) throw new IOException("未能确认防护状态。");
            }
            catch
            {
                Restore(lease);
                throw;
            }
        }
    }

    static void Restore(Lease lease)
    {
        if (!ReferenceEquals(lease, current)) return;
        if (!lease.Store.Absent()) lease.Store.RemoveIfExact(lease.Image);
        if (!lease.Store.Absent()) throw new IOException("未能确认防护已关闭。");
        current = null;
    }

    public static async Task Disable(Identity identity, CancellationToken token)
    {
        Lease lease;
        lock (Sync) lease = current ?? throw new InvalidOperationException("防护已关闭。");
        await IdentityWork.Verify(identity, token).ConfigureAwait(false);
        lock (Sync)
        {
            token.ThrowIfCancellationRequested();
            Restore(lease);
        }
    }

}

