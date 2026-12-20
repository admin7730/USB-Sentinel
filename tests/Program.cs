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
Check(new State().Mode == Mode.Off, "off at startup");
var old = System.Text.Json.JsonSerializer.Deserialize<State>("{\"Mode\":0}");
Check(old!.Mode == Mode.Off, "old profile starts off");
Check(System.Text.Json.JsonSerializer.Deserialize<State>("{\"Mode\":2}")!.Mode == Mode.Off, "no auto-enable");
Bad(s => s.Kit = null);
Bad(s => s.Hello = null);
Bad(s => s.ScanPending = true);
Bad(s => s.Mode = Mode.On);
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
var unplugged = Prepare(devices: [hub, builtIn]);
Check(unplugged.Instances.Contains(tokenNode.Id) && ConnectionCheck.Assess(unplugged,live).Ids.Length == 0, "reconnect granted key");
var noGrant = Fixture();
noGrant.Rules.Clear();
Check(!Prepare(noGrant,[hub,builtIn]).Instances.Contains(tokenNode.Id), "no implicit grant from enrollment");
var composite = Device.Identify(tokenNode, [hid], usb with { Interfaces = ["00.00 0B0000","01.00 030000","02.00 030000"] });
var authorized = Fixture();
authorized.Rules[0] = approval with { Snapshot = composite };
Check(Prepare(authorized,[hub,builtIn]).SameAs(Prepare(authorized,[hub,builtIn,composite])), "authorized composite reconnect");
Reject(()=>Prepare(devices:[hub,builtIn,composite]), "changed key blocked");
Reject(() => Prepare(devices: [hub, builtIn, Device.Identify(tokenNode, [hid], usb with { Digest = new string('2', 64) })]), "changed configuration");
var approved = Fixture();
approved.Rules.Add(approval with { Snapshot = storage });
var extra = Prepare(approved, [.. live, storage]);
Check(extra.Instances.Contains(storage.Root.Id), "approved live device");
Check(!Prepare(approved).Instances.Contains(storage.Root.Id), "offline exceptions omitted");
foreach (var invalid in new[] {
    Device.Identify(tokenNode, [hid], usb with { Interfaces = ["00.00 030000","01.00 030101"] }),
    Device.Identify(tokenNode, [hid, hid with { Id = @"HID\OTHER" }], usb),
    Device.Identify(tokenNode, [hid], usb with { Interfaces = ["00.00 030000","01.00 080650"] }),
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
Check(Organization.Standalone(0, 2, 1, false, 0, 0), "S_FALSE with no account");
Check(!Organization.Standalone(0, 2, 1, true, 0, 0), "never ignore account");
Check(!Organization.Standalone(0, 2, -1, false, 0, 0), "work account query error");
Check(!Organization.Standalone(0, 2, 0, false, 1, 0), "MDM query error");
var platformOnly = Fixture();
platformOnly.Keys.Clear(); platformOnly.Rules.Clear();
Check(Prepare(platformOnly, [hub,builtIn]).Instances.Length == 2, "Hello without security key");
Check(ConnectionCheck.Assess(plan, live).Ids.Length == 0, "known");
Check(ConnectionCheck.Assess(plan, [..live,storage]).Started, "started coverage gap");
var blocked = Device.Identify(storage.Root with { Status=0, Problem=28 }, [], storage.Usb);
Check(ConnectionCheck.Assess(plan,[blocked]) is { Started:false, Ids.Length:1 }, "new blocked candidate");
Check(ConnectionCheck.Assess(plan, [..live,storage,storage]).Ids.Length==1, "deduplicate");
// Simulated PnP and hub states only. No OS eject entry point is compiled in this project.
Check(typeof(Inventory).GetMethod("RequestSafeRemoval")==null,"no real removal in tests");
var diskRoot=storage.Root with { Service="USBSTOR", Address=3, Capabilities=0x94, Status=0x180600A, Compatible=[@"USB\Class_08"] };
var diskChild=diskRoot with { Id=@"USBSTOR\DISK&TEST\AAA", Parent=diskRoot.Id, Class="DiskDrive", Service="disk", Status=0x180200A };
var flash=Device.Identify(diskRoot,[diskChild],storage.Usb);
Check(StorageGuard.Eligible(plan,flash),"new removable single disk");
foreach (var bypass in new[]{
    token,builtIn,hub,storage,
    Device.Identify(diskRoot with {Capabilities=12},[diskChild],storage.Usb),
    Device.Identify(diskRoot with {Status=8},[diskChild],storage.Usb),
    Device.Identify(diskRoot with {Service="usbccgp"},[diskChild],storage.Usb),
    Device.Identify(diskRoot,[diskChild],storage.Usb with {Accessible=null}),
    Device.Identify(diskRoot,[diskChild],storage.Usb with {Interfaces=["00.00 080650","01.00 030101"]}),
    Device.Identify(diskRoot,[diskChild,hid],storage.Usb),
    Device.Identify(diskRoot,[diskChild,diskChild with {Id="other"}],storage.Usb),
    Device.Identify(diskRoot,[diskChild with {Parent="other"}],storage.Usb)
}) Check(!StorageGuard.Eligible(plan,bypass),"never eject ambiguous, internal, mixed or input devices");
var permanent = Fixture();
permanent.Rules.Add(approval with {Snapshot=flash});
var allowedFlash = Prepare(permanent);
Check(!StorageGuard.Eligible(allowedFlash,flash) && allowedFlash.Instances.Contains(diskRoot.Id),"permanently registered disk is exempt");
Check(ConnectionCheck.Assess(allowedFlash,[flash]).Ids.Length==0,"no cover on trusted reconnect");
var unknown = new StorageGuard(plan);
Check(unknown.Observe([flash],false,_=>false).Requests.Length==0,"no action on unverified policy");
var first=unknown.Observe([flash],true,_=>false);
Check(first.Notice is { Devices:1, Pending:true } && first.Requests.Length==1,"request once on insert");
Check(unknown.Observe([flash],true,_=>true).Requests.Length==0,"no duplicate pending eject");
Check(unknown.Complete(flash,EjectResult.Accepted),"Windows accepted");
Check(unknown.Observe([],true,_=>true).Notice is { Devices:1, RemovedFromWindows:true },"node gone, plug remains");
Check(unknown.Observe([],true,_=>false).Notice.Devices==1,"debounce empty scan");
Check(unknown.Observe([],true,_=>false).Notice.Devices==0,"confirmed removal releases cover");
Check(unknown.Observe([flash],true,_=>true).Requests.Length==1,"new connection eligible again");
Check(unknown.Complete(flash,EjectResult.Vetoed),"Windows veto");
Check(unknown.Observe([flash],true,_=>true) is {Notice.Failed:true,Requests.Length:0},"no force or duplicate on veto");
var reconnect = new StorageGuard(plan);
reconnect.RememberPresent([flash]);
Check(reconnect.Observe([flash],true,_=>true).Requests.Length==0,"no removal of pre-existing disks");
var second=Device.Identify(diskRoot with {Id=@"USB\VID_4444&PID_AAAA\TWO",Address=4},[],usb);
Check(unknown.Observe([flash,second],true,_=>true).Notice.Devices==2,"two suspects");
Check(unknown.Observe([second],true,_=>false).Notice.Devices==1,"keep warning on partial removal");
byte[] port=new byte[35];port[0]=3;
Check(Inventory.ParsePort(3,port)==false,"empty USB port");
port[31]=1;
Check(Inventory.ParsePort(3,port)==true && Inventory.ParsePort(4,port)==null && Inventory.ParsePort(3,port[..34])==null,"hub status and validation");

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
var oldProfile = new State { Keys = [new Key([42],[11],[12],8)] };
var legacy = new TestAuthenticator();
var oldKey = oldProfile.Keys.Single();
legacy.RejectProof = true;
Reject(()=>new Identity(oldProfile,legacy).Enroll(true,qs,ans),"reject unverified legacy migration");
Check(legacy.HelloCreates == 0 && legacy.KeyCreates == 0 && !oldProfile.Enrolled, "no enrollment without proof");
legacy.RejectProof = false;
legacy.Cancel = true;
try { new Identity(oldProfile,legacy).Enroll(true,qs,ans); throw new Exception("missing cancellation"); }
catch(OperationCanceledException){Check(!oldProfile.Enrolled && oldProfile.Keys.Single() == oldKey,"cancel preserves old credential");}
legacy.Cancel = false;
using (var cts = new CancellationTokenSource())
using (var entered = new ManualResetEventSlim())
{
    int ui = Environment.CurrentManagedThreadId;
    int verifier = 0;
    legacy.WaitForUser = () => {
        verifier = Environment.CurrentManagedThreadId;
        entered.Set();
        if (!cts.Token.WaitHandle.WaitOne(5000)) throw new TimeoutException("caller blocked by verification");
        cts.Token.ThrowIfCancellationRequested();
    };
    var inFlight = IdentityWork.Run(()=>new Identity(oldProfile,legacy,cts.Token).Enroll(true,qs,ans), cts.Token);
    Check(entered.Wait(3000) && !inFlight.IsCompleted && verifier != ui,"credential prompt leaves UI thread available");
    cts.Cancel();
    try { inFlight.GetAwaiter().GetResult(); throw new Exception("failed to cancel"); }
    catch(OperationCanceledException){Check(!oldProfile.Enrolled && oldProfile.Keys.Single()==oldKey,"interrupted verification preserves profile");}
}
legacy.WaitForUser = null;
int previousProofCount = legacy.KeyVerifications;
var migratedCode = IdentityWork.Run(()=>new Identity(oldProfile,legacy).Enroll(true,qs,ans),default).GetAwaiter().GetResult();
Check(oldProfile.Enrolled && oldProfile.Kit!.PasswordMatches(migratedCode),"retry migration completes");
Check(legacy.KeyVerifications == previousProofCount+1 && legacy.KeyCreates == 0 && oldProfile.Keys.Single()==oldKey,"legacy key is verified once and preserved");
foreach(var (name,offset) in new[]{("MakeOptions",64),("GetOptions",72)})
{
    var structure = typeof(WebAuthn).GetNestedType(name,System.Reflection.BindingFlags.NonPublic)!;
    Check(System.Runtime.InteropServices.Marshal.OffsetOf(structure,"CancellationId").ToInt32()==offset,"x64 WebAuthn cancel pointer");
}
var path = WindowsRestrictions.Path;
Check(System.Text.RegularExpressions.Regex.IsMatch(path, @"\ASoftware\\SentinelTest-[a-f0-9]{32}\z"), "test hive isolation");
var store = new WindowsRestrictions();
Check(store.Absent(), "fresh fixture");
Reject(() => PolicySession.Enable(store, plan, () => extra), "changed during scan");
Check(store.Absent(), "no writes on rejection");
try
{
    foreach (bool hardware in new[] {true, false})
    {
        var provider = new TestAuthenticator();
        var identity = new Identity(hardware ? Fixture() : platformOnly, provider);
        var initial = hardware ? plan : Prepare(platformOnly,[hub,builtIn]);
        PolicySession.Enable(store, initial, () => initial);
        Check(PolicySession.Active && PolicySession.Intact() && provider.KeyVerifications + provider.HelloPrompts == 0, "enable without prompt");
        using (var fixture = Registry.CurrentUser.OpenSubKey(path))
            Check(fixture?.GetValue("DenyDeviceIDs") is 1, "isolated registry");
        Reject(() => store.InstallIfAbsent(image), "no overwrite");
        Reject(() => store.RemoveIfExact(image), "other session cannot remove");
        provider.RejectProof = true;
        Reject(()=>PolicySession.Disable(identity, default).GetAwaiter().GetResult(),"invalid proof");
        Check(PolicySession.Intact(),"rejection keeps protection");
        provider.RejectProof = false;
        using var cancel = new CancellationTokenSource();
        provider.WaitForUser = cancel.Cancel;
        try { PolicySession.Disable(identity,cancel.Token).GetAwaiter().GetResult(); throw new Exception("cancel ignored"); }
        catch(OperationCanceledException){Check(PolicySession.Intact(),"cancellation keeps protection");}
        provider.WaitForUser = null;
        var count = hardware ? provider.KeyVerifications : provider.HelloPrompts;
        PolicySession.Disable(identity,default).GetAwaiter().GetResult();
        Check((hardware ? provider.KeyVerifications : provider.HelloPrompts) == count+1, "one successful verification");
        Check(!PolicySession.Active && store.Absent(),"clean shutdown");
    }
    var stateForRestart = Fixture();
    Entry[] written = [new(now, "PolicyWritten", "Info", "Sentinel", "")];
    var restoredProvider = new TestAuthenticator();
    var restoredIdentity = new Identity(stateForRestart, restoredProvider);
    Check(PolicySession.Resume(stateForRestart,written,live)==null && store.Absent(),"never re-create missing policy");
    store.InstallIfAbsent(image);
    Check(PolicySession.Resume(stateForRestart,[],live)==null,"no unverified owner");
    Check(PolicySession.Resume(stateForRestart,[written[0] with {Kind="PolicyRemoved"},..written],live)==null,"closed history");
    Check(PolicySession.Resume(stateForRestart,written,[..live,storage])==null,"unknown attached on first migration");
    Check(PolicySession.Resume(stateForRestart,written,live)?.SameAs(plan)==true && PolicySession.Intact(),"legacy rule migration");
    Check(stateForRestart.PolicyReceipt!=null && restoredProvider.KeyVerifications==0,"no login for read-only recognition");
    var persisted=System.Text.Json.JsonSerializer.Deserialize<State>(System.Text.Json.JsonSerializer.Serialize(stateForRestart))!;
    Check(PolicySession.Recognize(persisted,[],[..live,storage])?.Plan.SameAs(plan)==true,"persisted policy is independent of new devices");
    persisted.PolicyReceipt=persisted.PolicyReceipt! with {Id=Guid.NewGuid()};
    Check(PolicySession.Recognize(persisted,written,live)==null,"mismatched ID cannot fall back to legacy migration");
    restoredProvider.RejectProof=true;
    Reject(()=>PolicySession.Disable(restoredIdentity,default).GetAwaiter().GetResult(),"resume needs authentication to disable");
    Check(PolicySession.Intact(),"failed verification keeps recovered restrictions");
    restoredProvider.RejectProof=false;
    PolicySession.Disable(restoredIdentity,default).GetAwaiter().GetResult();
    Check(store.Absent() && !PolicySession.Active,"authenticated cleanup of recovered restrictions");
    Reject(()=>PolicySession.Enable(store,plan,()=>plan,_=>throw new IOException("failed receipt")),"receipt failure");
    Check(store.Absent(),"receipt is durable before policy commit");
    PolicyReceipt? saved=null;
    PolicySession.Enable(store,plan,()=>plan,receipt=>saved=receipt);
    Check(saved!=null && WindowsRestrictions.ReadLeaseId()==saved.Id && saved.Plan.SameAs(plan),"saved ID matches policy");
    PolicySession.Disable(restoredIdentity,default).GetAwaiter().GetResult();
    store.InstallIfAbsent(image);
    using (var key = Registry.CurrentUser.OpenSubKey(path, true)) key!.SetValue("Foreign", 2);
    Check(PolicySession.Resume(stateForRestart,written,live)==null && !PolicySession.Active,"never adopt changed policy");
    Check(PolicySession.Resume(Fixture(),written,live)==null,"legacy match checks every value");
    Reject(() => store.RemoveIfExact(image), "foreign value preservation");
    using (var key = Registry.CurrentUser.OpenSubKey(path, true))
    {
        Check(key!.GetValue("Foreign") is 2, "foreign value intact");
        key.DeleteValue("Foreign");
    }
    store.RemoveIfExact(image);
    Check(store.Absent(), "final cleanup");
    var shutdown = typeof(PolicySession).GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(m=>m.DeclaringType==typeof(PolicySession)).Select(m=>m.Name).ToHashSet();
    Check(shutdown.SetEquals(["get_Active","HasResidualPolicy","Intact","Recognize","Resume","Enable","Disable"]),
        "public policy interface limited to verified control");
    Check(typeof(PolicySession).GetMethod("Disable")!.GetParameters()[0].ParameterType==typeof(Identity),
        "closing requires identity verification");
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

