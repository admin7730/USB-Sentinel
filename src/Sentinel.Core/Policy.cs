namespace Sentinel;

public enum Mode { Audit, Off, On, Lockdown, Recovery, Degraded }
public record Grant(Device Snapshot, string Scope, string Note, DateTimeOffset Created, DateTimeOffset? Until, bool Once)
{
    public bool Live(DateTimeOffset now) => Until == null || Until > now;
}
public record Finding(Device Device, string Decision, string Detail)
{
    public bool Denied => Decision is "WouldDeny" or "Changed" or "Restricted";
}
public static class Policy
{
    public static bool Eligible(Device d) => d.Origin == Origin.ExternalCandidate && d.Usb.Digest.Length == 64
        && d.Usb.Interfaces.Length > 0 && !d.Usb.DeviceClass.StartsWith("09") && d.Root.Problem == 0
        && !d.Children.Any(c => c.Problem != 0);
    public static Finding Evaluate(Device d, IEnumerable<Grant> rules, Mode mode, DateTimeOffset now)
    {
        Finding Result(string decision, string detail = "") => new(d, decision, detail);
        if (mode == Mode.Off) return Result("Off");
        if (d.Origin == Origin.Infrastructure) return Result("Protected");
        if (d.Origin == Origin.InternalCandidate) return Result("InternalReview");
        if (d.Origin != Origin.ExternalCandidate) return Result("Review");
        var active = rules.Where(g => g.Live(now)).ToArray();
        var exact = active.FirstOrDefault(g => g.Snapshot.Fingerprint == d.Fingerprint);
        if (exact == null) return active.Any(g => g.Snapshot.Root.Id == d.Root.Id || g.Snapshot.Root.Container == d.Root.Container)
            ? Result("Changed") : Result("WouldDeny");
        if (!Eligible(d)) return Result("WouldDeny");
        if (exact.Scope == "all") return Result("WouldAllow");
        var denied = d.Usb.Interfaces.Where(i => !(exact.Scope == "storage" ? i.Split(' ')[1].StartsWith("08") : i == exact.Scope)).ToArray();
        return denied.Length > 0 ? Result("Restricted", string.Join(", ", denied)) : Result("WouldAllow", exact.Scope);
    }
}
public record Entry(DateTimeOffset Time, string Kind, string Level, string Target, string Detail);
public class Observer
{
    public Dictionary<string, Finding> Previous { get; private set; } = new();
    static string Difference(Device before, Device after)
    {
        List<string> changes = [];
        if (before.Port != after.Port) changes.Add("port");
        if (before.Root.Container != after.Root.Container) changes.Add("container");
        if (before.Usb.Serial != after.Usb.Serial) changes.Add("serial");
        if (before.Usb.Accessible != after.Usb.Accessible) changes.Add("connector");
        if (before.Usb.Digest != after.Usb.Digest) changes.Add(after.Usb.Digest == "" ? "descriptor-unavailable" : "descriptor");
        if (!before.Usb.Interfaces.SequenceEqual(after.Usb.Interfaces)) changes.Add("interface-list");
        if (!before.Children.Select(x => x.Id).Order().SequenceEqual(after.Children.Select(x => x.Id).Order())) changes.Add("child-list");
        return changes.Count == 0 ? "PnP-metadata" : string.Join(",", changes);
    }
    public List<Entry> Update(Device[] devices, List<Grant> rules, Mode mode, DateTimeOffset now)
    {
        var events = new List<Entry>();
        var current = devices.ToDictionary(x => x.Root.Id);
        foreach (var g in rules.ToArray())
            if (!g.Live(now) || g.Once && (!current.TryGetValue(g.Snapshot.Root.Id, out var device) || device.Fingerprint != g.Snapshot.Fingerprint))
            {
                rules.Remove(g);
                events.Add(new(now, "Expired", "Info", g.Snapshot.Root.Name, g.Snapshot.Fingerprint[..12]));
            }
        foreach (var (id, old) in Previous)
            if (!current.ContainsKey(id)) events.Add(new(now, "Removed", "Info", old.Device.Root.Name, old.Device.Fingerprint[..12]));
        var next = new Dictionary<string, Finding>();
        foreach (var d in devices)
        {
            var finding = Policy.Evaluate(d, rules, mode, now);
            next.Add(d.Root.Id, finding);
            Previous.TryGetValue(d.Root.Id, out var last);
            if (last?.Device.Fingerprint != d.Fingerprint)
                events.Add(new(now, last == null ? "Present" : d.Usb.Digest == "" ? "IncompleteRead" : "IdentityChanged", last == null ? "Info" : "Warning", d.Root.Name, d.Fingerprint[..12] + (last == null ? "" : " " + Difference(last.Device, d))));
            if (last?.Decision != finding.Decision || last.Device.Fingerprint != d.Fingerprint)
                events.Add(new(now, finding.Decision, finding.Denied ? "Warning" : "Info", d.Root.Name, d.Fingerprint[..12] + " " + finding.Detail));
        }
        Previous = next;
        return events;
    }
}

