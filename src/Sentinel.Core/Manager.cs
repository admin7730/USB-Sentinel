namespace Sentinel;
public sealed class State
{
    // Live policy ownership is process-local. Ignore legacy modes in saved profiles.
    [System.Text.Json.Serialization.JsonIgnore]
    public Mode Mode { get; set; } = Mode.Off;
    public NativeLab.PolicyReceipt? PolicyReceipt { get; set; }
    public Device[]? Baseline { get; set; }
    public Dictionary<string, DeviceRecord> Catalog { get; set; } = [];
    public List<Key> Keys { get; set; } = [];
    public Key? Hello { get; set; }
    public RecoveryKit? Kit { get; set; }
    public List<Grant> Rules { get; set; } = [];
    public Throttle Attempts { get; set; } = new();
    public bool ScanPending { get; set; }
    public bool Enrolled => Hello != null && Kit != null;
}
public record DeviceRecord(Device Device, DateTimeOffset FirstSeen, DateTimeOffset LastSeen);
public record View(Mode Mode, Finding[] Findings, Grant[] Grants, Entry[] Events, string[] Keys, bool Enrolled,
    string[] Questions, DeviceRecord[] Catalog, bool Pending, int Baseline);
public sealed class Manager(State state)
{
    public readonly Observer Observer = new();
    public List<Entry> Events { get; } = [];
    public bool CatalogDirty { get; set; }
    static DateTimeOffset Now => DateTimeOffset.UtcNow;
    public void Log(string kind, string detail = "", string level = "Info") => Events.Add(new(Now, kind, level, "Sentinel", detail));
    public void Scan(Device[] devices)
    {
        if (state.Baseline != null && Observer.Previous.Count == 0)
        {
            foreach (var original in state.Baseline.Where(x => x.Origin == Origin.InternalCandidate))
            {
                var current = devices.FirstOrDefault(x => x.Port == original.Port);
                if (current?.Fingerprint != original.Fingerprint)
                    Log(current == null ? "BaselineMissing" : "BaselineChanged", original.Fingerprint[..12], "Warning");
            }
        }
        state.Baseline ??= devices;
        var seen = Now;
        foreach (var d in devices)
        {
            if (!state.Catalog.TryGetValue(d.Fingerprint, out var previous))
            {
                state.Catalog[d.Fingerprint] = new(d, seen, seen);
                CatalogDirty = true;
            }
            else
            {
                state.Catalog[d.Fingerprint] = previous with { Device = d, LastSeen = seen };
            }
        }
        // Persist the last sighting at disconnect. Do not write on every timer tick.
        foreach (var previous in Observer.Previous.Values)
            if (!devices.Any(d => d.Fingerprint == previous.Device.Fingerprint)) CatalogDirty = true;

        Events.AddRange(Observer.Update(devices, state.Rules, state.Mode, Now));
    }
    public View Snapshot(Entry[] history) => new(state.Mode, Observer.Previous.Values.ToArray(), state.Rules.ToArray(),
        history, state.Keys.Select(k => k.Label).ToArray(), state.Enrolled, state.Kit?.Questions ?? [],
        state.Catalog.Values.OrderByDescending(x => x.LastSeen).ToArray(), state.ScanPending, state.Baseline?.Length ?? 0);
    static void Require(bool ok) { if (!ok) throw new UnauthorizedAccessException(); }
    public void Change(string op, string value, string extra, string note)
    {
        Require(state.Enrolled && state.Mode == Mode.Off);
        switch (op)
        {
            case "Grant":
                var d = Observer.Previous.Values.SingleOrDefault(x => x.Device.Fingerprint == value)?.Device ?? throw new UnauthorizedAccessException();
                Require(Policy.Eligible(d) && note.Length <= 128);
                string[] spec = extra.Split('|');
                Require(spec.Length == 2 && (spec[0] is "all" or "storage" || d.Usb.Interfaces.Contains(spec[0])) && spec[1] is "once" or "hour" or "always");
                Require(spec[0] != "storage" || d.Usb.Interfaces.Any(x => x.Split(' ')[1].StartsWith("08")));
                state.Rules.RemoveAll(g => g.Snapshot.Root.Id == d.Root.Id);
                state.Rules.Add(new(d, spec[0], note, Now, spec[1] == "hour" ? Now.AddHours(1) : null, spec[1] == "once")); break;
            case "Remove": Require(state.Rules.RemoveAll(x => x.Snapshot.Fingerprint == value) == 1); break;

            default: throw new UnauthorizedAccessException();
        }
        Log(op, op is "Grant" or "Remove" ? value[..12] : "");
    }
}


