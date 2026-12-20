namespace Sentinel;

public enum EjectResult { Pending, Accepted, Vetoed, Changed, Failed }
public sealed record Notice(int Devices, bool Started, bool Pending, bool Failed, bool RemovedFromWindows);
public sealed record PortUpdate(Notice Notice, Device[] Requests);

// Session-local, single writer. A Windows safe removal is not a physical unplug.
public sealed class StorageGuard(NativeUsbPolicy plan)
{
    static readonly StringComparer Id = StringComparer.OrdinalIgnoreCase;
    sealed class Attempt(Device device)
    {
        public readonly Device Device = device;
        public EjectResult Result = EjectResult.Pending;
        public int Unknown;
    }
    readonly Dictionary<string, Attempt> attempts = new(Id);
    readonly HashSet<string> preexisting = new(Id);
    int absent;
    Notice last = new(0, false, false, false, false);

    // Never eject devices already attached when resuming a previous process's policy.
    public void RememberPresent(Device[] live) => preexisting.UnionWith(live.Select(d => d.Root.Id));

    public static bool PlainStorage(Device d)
    {
        var n = d.Root;
        return Policy.Eligible(d) && d.Usb.Accessible == true &&
            d.Usb.DeviceClass == "000000" && d.Usb.Interfaces is [var iface] && iface.EndsWith(" 080650", StringComparison.Ordinal) &&
            n.Id.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !n.Id.Contains("&MI_", StringComparison.OrdinalIgnoreCase) &&
            n.Parent.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) && n.Address is >= 1 and <= 255 &&
            Guid.TryParse(n.Container, out var container) && container != Guid.Empty &&
            n.Capabilities >= 0 && (n.Capabilities & 12) == 4 && (n.Status & 0x4008) == 0x4008 &&
            Id.Equals(n.Service, "USBSTOR") && n.Compatible.Contains(@"USB\Class_08", Id) &&
            d.Children is [var disk] && Id.Equals(disk.Parent,n.Id) && Id.Equals(disk.Class,"DiskDrive") &&
            Id.Equals(disk.Service, "disk") && disk.Id.StartsWith(@"USBSTOR\",StringComparison.OrdinalIgnoreCase) &&
            (disk.Status & 8) != 0 && Device.Identify(n, d.Children, d.Usb) == d;
    }

    public static bool Eligible(NativeUsbPolicy original, Device d) =>
        !original.Instances.Contains(d.Root.Id, Id) && !original.Fingerprints.Contains(d.Fingerprint) && PlainStorage(d);

    public bool Complete(Device requested, EjectResult result)
    {
        if (!attempts.TryGetValue(requested.Root.Id,out var item) || !ReferenceEquals(item.Device,requested)) return false;
        item.Result = result;
        return true;
    }

    public PortUpdate Observe(Device[] live, bool canAct, Func<Node,bool?> connected)
    {
        var violation = ConnectionCheck.Assess(plan,live);
        var ids = new HashSet<string>(violation.Ids,Id);
        List<Device> requests = [];
        preexisting.IntersectWith(live.Select(d => d.Root.Id));
        foreach (var (id, item) in attempts.ToArray())
        {
            var node = item.Device.Root;
            if (ids.Contains(id)) { item.Unknown = 0; continue; }
            // Removing the devnode may leave the plug in place. Re-check the same hub/port.
            bool replaced = live.Any(d => Id.Equals(d.Root.Parent,node.Parent) && d.Root.Address == node.Address);
            bool? physicallyPresent = replaced ? false : connected(node);
            if (physicallyPresent == true || physicallyPresent == null && ++item.Unknown < 4)
                ids.Add(id);
            else attempts.Remove(id);
        }
        foreach (var d in live)
        {
            string id = d.Root.Id;
            if (!canAct || !ids.Contains(id) || preexisting.Contains(id) || attempts.ContainsKey(id) || !Eligible(plan,d)) continue;
            attempts.Add(id,new(d));
            requests.Add(d);
        }
        if (ids.Count == 0 && last.Devices != 0 && ++absent < 2) return new(last, []);
        absent = 0;
        bool pending = attempts.Values.Any(a => a.Result == EjectResult.Pending);
        bool failed = attempts.Values.Any(a => a.Result is EjectResult.Vetoed or EjectResult.Changed or EjectResult.Failed);
        bool accepted = attempts.Count > 0 && attempts.Count == ids.Count &&
            attempts.Values.All(a => a.Result == EjectResult.Accepted) && !violation.Started;
        last = new(ids.Count,violation.Started,pending,failed,accepted);
        return new(last,requests.ToArray());
    }
}
