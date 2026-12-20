#if !REGISTRY_FIXTURE
#error Test builds must not have access to the system policy adapter.
#endif
using Microsoft.Win32;
using Sentinel;
using Sentinel.NativeLab;

int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new Exception(name);
    ++passed;
}
void Reject(Action op, string name)
{
    try { op(); }
    catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or IOException)
    { ++passed; return; }
    throw new Exception(name);
}
var now = DateTimeOffset.UnixEpoch;
Node root = new(@"USB\ROOT_HUB30\TEST", @"PCI\TEST", "test", "", "USB", "", [], [],
    ["PCIROOT(0)#USBROOT(0)"], "none", 0, 0, 8, 0);
Descriptor usb = new(true, "2.00", "000000", "TEST", new string('1', 64), ["00.00 030000"]);
Device hub = Device.Identify(root, [], usb with { Accessible = null });
var tokenNode = root with { Id = @"USB\VID_1111&PID_AAAA\KEY", Parent = root.Id, Capabilities = 4,
    Locations = ["PCIROOT(0)#USBROOT(0)#USB(1)"], Container = "{00112233-4455-6677-8899-aabbccddeeff}" };
Node hid = tokenNode with { Id = @"HID\VID_1111&PID_AAAA\1", Parent = tokenNode.Id,
    Hardware = ["HID_DEVICE_UP:F1D0_U:0001"] };
var token = Device.Identify(tokenNode, [hid], usb);
var camera = tokenNode with { Id = @"USB\VID_2222&PID_BBBB\CAM", Capabilities = 0, Locations = ["INT"] };
var mi = camera with { Id = @"USB\VID_2222&PID_BBBB&MI_00\CAM", Parent = camera.Id };
var builtIn = Device.Identify(camera, [mi], usb with { Accessible = false, Interfaces = ["00.00 0E0000"] });
var storage = Device.Identify(tokenNode with { Id = @"USB\VID_3333&PID_CCCC\DISK", Locations = ["PORT2"],
    Container = Guid.NewGuid().ToString() }, [], usb with { Interfaces = ["00.00 080650"] });
Device[] live = [hub, builtIn, token];
Grant approval = new(token, "all", "", now, null, false);
State Fixture() => new()
{
    Keys = [new([1], [2], [3], 0)], Hello = new([7],[1],[2],0),
    Kit = new(["q1","q2","q3"],[1],[2],[3]), Rules = [approval], Baseline = live
};
NativeUsbPolicy Prepare(State? s = null, Device[]? devices = null) => NativeUsbPolicy.Prepare(s ?? Fixture(), devices ?? live, now);
var plan = Prepare();
Check(plan.Instances.Length == 3 && plan.Instances.Contains(camera.Id) && plan.Instances.Contains(mi.Id) &&
    plan.Instances.Contains(tokenNode.Id), "only exact USB instances");
Check(!plan.Instances.Contains(root.Id) && !plan.Instances.Contains(hid.Id), "no hubs or global HID exception");
Check(plan.SameAs(Prepare(devices: live.Reverse().ToArray())), "stable ordering");
Check(plan.DeniedIds.All(x => x.StartsWith(@"USB\") && !x.Contains('*') && !x.EndsWith("_09")), "narrow compatible IDs");
foreach (var id in new[] { @"USB\COMPOSITE", @"USB\Class_03", @"USB\Class_08", @"USB\Class_02", @"USB\Class_E0" })
    Check(plan.DeniedIds.Contains(id), id);
void Bad(Action<State> change)
{
    var s = Fixture();
    change(s);
    Reject(() => Prepare(s), "unsafe state");
}
Bad(s => s.Keys.Clear());
Bad(s => s.Kit = null);
Bad(s => s.Hello = null);
Bad(s => s.ScanPending = true);
Bad(s => s.Mode = Mode.Off);
Bad(s => s.Baseline = null);
Bad(s => s.Rules.Clear());
Bad(s => s.Rules.Add(approval));
Bad(s => s.Rules[0] = approval with { Once = true });
Bad(s => s.Rules[0] = approval with { Until = now.AddMinutes(1) });
Bad(s => s.Rules[0] = approval with { Scope = "storage" });
Bad(s => s.Rules[0] = approval with { Created = now.AddDays(1) });
Bad(s => s.Rules[0] = approval with { Snapshot = token with { Port = "other" } });
Bad(s => s.Baseline = [.. live, storage with { Origin = Origin.Unresolved }]);
Reject(() => Prepare(devices: [hub, token]), "missing internal");
Reject(() => Prepare(devices: [.. live, token]), "duplicate");
Reject(() => Prepare(devices: [.. live, storage]), "unknown");
Reject(() => Prepare(devices: [hub, builtIn]), "no token");
Reject(() => Prepare(devices: [hub, builtIn, Device.Identify(tokenNode, [hid], usb with { Digest = new string('2', 64) })]), "changed configuration");
var approved = Fixture();
approved.Rules.Add(approval with { Snapshot = storage });
var extra = Prepare(approved, [.. live, storage]);
Check(extra.Instances.Contains(storage.Root.Id), "approved live device");
Check(!Prepare(approved).Instances.Contains(storage.Root.Id), "offline exceptions omitted");
foreach (var invalid in new[] {
    Device.Identify(tokenNode, [hid], usb with { Interfaces = ["00.00 030000","01.00 030101"] }),
    Device.Identify(tokenNode, [hid, hid with { Id = @"HID\OTHER" }], usb),
    Device.Identify(tokenNode, [hid with { Hardware = [] }], usb),
    Device.Identify(tokenNode with { Id = @"USB\VID_1111&PID_AAAA\*" }, [hid], usb)
})
{
    var s = Fixture();
    s.Rules[0] = approval with { Snapshot = invalid };
    Reject(() => Prepare(s, [hub, builtIn, invalid]), "mixed or invalid token");
}

var image = new PolicyImage(plan);
Check(image.Values.Single(v => v.Name == "DenyDeviceIDsRetroactive").Data.Equals(0), "non-retroactive");
Check(image.Values.Single(v => v.Name == "AllowDenyLayered").Data.Equals(1), "layered");
Check(!image.Matches(new PolicyImage(plan).Values), "unique ownership");
Check(!image.Matches(image.Values.Skip(1)), "missing value");
Check(!image.Matches(image.Values.Append(new("", "other", 1))), "foreign entry");
Check(Organization.Standalone(0, 2, 0, false, 0, 0), "workgroup");
Check(!Organization.Standalone(0, 3, 0, false, 0, 0), "domain");
Check(!Organization.Standalone(0, 2, 0, true, 0, 0), "work account");
Check(!Organization.Standalone(0, 2, 0, false, 0, 1), "MDM");
Check(!Organization.Standalone(5, 2, 0, false, 0, 0), "domain query error");
Check(!Organization.Standalone(0, 2, 1, false, 0, 0), "work account query error");
Check(!Organization.Standalone(0, 2, 0, false, 1, 0), "MDM query error");
var pending = new TaskCompletionSource<Device[]>();
Check(PolicySession.ScanWithin(pending.Task, TimeSpan.FromMilliseconds(25), default) == null, "scan timeout");
Check(PolicySession.ScanWithin(pending.Task, TimeSpan.FromMinutes(5), new CancellationToken(true)) == null, "cancel");
Check(PolicySession.ScanWithin(Task.FromResult(live), TimeSpan.FromMinutes(5), default) == live, "scan complete");
Console.WriteLine($"Policy and identity checks passed: {passed}");

void Run(IRestrictions restrictions, NativeUsbPolicy initial, Func<NativeUsbPolicy> verify, Action<Func<bool>> observe)
    => PolicySession.Execute(restrictions, initial, verify, f => { observe(f); return Task.CompletedTask; }).GetAwaiter().GetResult();

var platformOnly = Fixture();
platformOnly.Keys.Clear(); platformOnly.Rules.Clear();
Check(Prepare(platformOnly, [hub,builtIn]).Instances.Length == 2, "Hello without security key");
Check(ConnectionCheck.Assess(plan, live).Ids.Length == 0, "known");
Check(ConnectionCheck.Assess(plan, [..live,storage]).Started, "started coverage gap");
var blocked = Device.Identify(storage.Root with { Status=0, Problem=28 }, [], storage.Usb);
Check(ConnectionCheck.Assess(plan,[blocked]) is { Started:false, Ids.Length:1 }, "new blocked candidate");
Check(ConnectionCheck.Assess(plan, [..live,storage,storage]).Ids.Length==1, "deduplicate");
string[] qs = ["第一个问题", "第二个问题", "第三个问题"], ans = ["波光", "湖泊", "雨声"];
foreach(var hardware in new[]{true,false})
{
    State profile = new();
    var provider = new TestAuthenticator();
    var identity = new Identity(profile, provider);
    Reject(identity.Verify, "unenrolled");
    var password = identity.Enroll(hardware, qs, ans);
    Check(profile.Enrolled && profile.Keys.Count == (hardware ? 1 : 0), "enrollment");
    var originalKit = profile.Kit;
    Check(password.Length == 47 && originalKit!.PasswordMatches(password), "generated recovery secret");
    var route = hardware ? "hello-password" : "password-answers";
    Reject(()=>identity.Recover(route,"wrong",ans,now),"bad recovery secret");
    try { identity.Recover(route,password,ans,now); throw new Exception("throttle"); }
    catch(TimeoutException){passed++;}
    Reject(()=>identity.Recover(hardware ? "hello-answers" : route,password,["波光","湖泊","错"],now.AddHours(1)),"all answers required");
    if (hardware)
    {
        provider.RejectProof = true;
        Reject(()=>identity.Recover(route,password,[],now.AddHours(2)),"Hello required with password");
        Reject(()=>identity.Recover("hello-answers","",ans,now.AddHours(2)),"Hello required with answers");
        provider.RejectProof = false;
    }
    else Reject(()=>identity.Recover("hello-answers","",ans,now.AddHours(2)),"no route confusion");
    provider.Cancel = true;
    try { identity.Recover(route,password,ans,now.AddHours(3)); throw new Exception("missing cancellation"); }
    catch(OperationCanceledException){Check(profile.Kit==originalKit,"cancelled changes");}
    provider.Cancel = false;
    var replacement = identity.Recover(route,password,ans,now.AddHours(4));
    Check(!profile.Kit!.PasswordMatches(password) && profile.Kit.PasswordMatches(replacement),"rotation");
    if (hardware)
    {
        var previous = profile.Keys[0];
        identity.Recover("hello-answers","",ans,now.AddHours(5));
        Check(profile.Keys[0]!=previous && provider.HelloPrompts >= 3,"question route rebind");
    }
    var serialized = System.Text.Json.JsonSerializer.Serialize(profile);
    Check(!serialized.Contains(password) && !serialized.Contains(replacement),"no raw password");
    provider.RejectProof = true;
    Reject(()=>identity.Enroll(!hardware,qs,ans),"method switch requires old factor");
}
var path = WindowsRestrictions.Path;
Check(System.Text.RegularExpressions.Regex.IsMatch(path, @"\ASoftware\\SentinelTest-[a-f0-9]{32}\z"), "test hive isolation");
var store = new WindowsRestrictions();
Check(store.Absent(), "fresh fixture");
Reject(() => Run(store, plan, () => throw new UnauthorizedAccessException(), _ => {}), "authentication");
Reject(() => Run(store, plan, () => extra, _ => {}), "changed during authentication");
Check(store.Absent(), "no writes on rejection");
try
{
    Run(store, plan, () => plan, intact =>
    {
        Check(intact(), "readback");
        using var fixture = Registry.CurrentUser.OpenSubKey(path);
        Check(fixture?.GetValue("DenyDeviceIDs") is 1, "isolated registry");
        Reject(() => store.InstallIfAbsent(image), "no overwrite");
        Reject(() => store.RemoveIfExact(image), "other session cannot remove");
        Check(intact(), "foreign session did not mutate");
    });
    Check(store.Absent(), "clean shutdown");
    Reject(() => Run(store, plan, () => plan, _ => throw new IOException("simulated")), "failure");
    Check(store.Absent(), "exception rollback");
    store.InstallIfAbsent(image);
    using (var key = Registry.CurrentUser.OpenSubKey(path, true)) key!.SetValue("Foreign", 2);
    Reject(() => store.RemoveIfExact(image), "foreign value preservation");
    using (var key = Registry.CurrentUser.OpenSubKey(path, true))
    {
        Check(key!.GetValue("Foreign") is 2, "foreign value intact");
        key.DeleteValue("Foreign");
    }
    store.RemoveIfExact(image);
    Check(store.Absent(), "final cleanup");
}
finally
{
    if (!store.Absent())
    {
        using (var key = Registry.CurrentUser.OpenSubKey(path, true))
        {
            foreach (var sub in PolicyImage.Children)
                key?.DeleteSubKey(sub, false);
        }
        Registry.CurrentUser.DeleteSubKey(path, false);
    }
}
Console.WriteLine($"All {passed} checks passed. HKCU transient fixture removed. No system policy or device touched.");

