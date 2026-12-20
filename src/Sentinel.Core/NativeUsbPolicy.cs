using System.Text.RegularExpressions;

namespace Sentinel;

// Pure plan only. No policy handles, registry writes, device operations or authentication prompts.
public sealed record NativeUsbPolicy(string[] Instances, string[] DeniedIds, string[] Fingerprints)
{
    // USB compatible IDs, not setup class GUIDs. Never include the USB hub class (09).
    static readonly string[] Classes =
        ["01","02","03","05","06","07","08","0A","0B","0D","0E","0F","10","11","12","13","DC","E0","EF","FE","FF"];
    static readonly StringComparer Id = StringComparer.OrdinalIgnoreCase;
    static readonly Regex Physical = new(@"\AUSB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\[A-Z0-9_&.+-]+\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    static readonly Regex Interface = new(@"\AUSB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}&MI_[0-9A-F]{2}\\[A-Z0-9_&.+-]+\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    static void Require(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }
    static bool FidoCollection(Node child) =>
        child.Id.StartsWith(@"HID\", StringComparison.OrdinalIgnoreCase) &&
        child.Hardware.Concat(child.Compatible).Contains("HID_DEVICE_UP:F1D0_U:0001", Id);

    public bool SameAs(NativeUsbPolicy other) => Instances.SequenceEqual(other.Instances, Id) &&
        DeniedIds.SequenceEqual(other.DeniedIds, Id) && Fingerprints.SequenceEqual(other.Fingerprints);

    public static NativeUsbPolicy Prepare(State state, Device[] live, DateTimeOffset now)
    {
        Require(state.Mode == Mode.Off && !state.ScanPending,
            "请等待当前防护操作完成。");
        Require(state.Enrolled, "请完成身份验证及恢复设置。");
        var baseline = state.Baseline ?? throw new InvalidOperationException("没有基线。");
        Require(baseline.All(d => d.Origin != Origin.Unresolved) && live.All(d => d.Origin != Origin.Unresolved),
            "仍有待确认设备。");
        Require(live.Any(d => d.Origin == Origin.Infrastructure) && live.Select(d => d.Root.Id).Distinct(Id).Count() == live.Length,
            "USB 根节点缺失或实例冲突。");
        static string[] Protected(Device[] devices) => devices
            .Where(d => d.Origin is Origin.InternalCandidate or Origin.Infrastructure)
            .Select(d => d.Fingerprint).Order(StringComparer.Ordinal).ToArray();
        Require(Protected(live).SequenceEqual(Protected(baseline)), "内置设备或控制器与基线不一致。");

        HashSet<string> allow = new(Id);
        // Only an explicit permanent whole-device grant can allow a key to
        // reconnect. Never infer trust from a usage page, VID or key enrollment.
        var exceptions = state.Rules.Where(g => g is { Scope: "all", Once: false, Until: null }
            && g.Created <= now && (StorageGuard.PlainStorage(g.Snapshot) ||
                state.Keys.Count != 0 && g.Snapshot.Children.Any(FidoCollection))).ToArray();
        var offline = exceptions
            .Where(g => !live.Any(d => Id.Equals(d.Root.Id, g.Snapshot.Root.Id)))
            .Select(g => g.Snapshot).ToArray();
        var devices = live.Concat(offline).ToArray();
        Require(offline.All(d => d.Origin == Origin.ExternalCandidate), "请核对离线设备的授权。");
        foreach (var d in devices)
        {
            var n = d.Root;
            Require(Device.Identify(n, d.Children, d.Usb) == d, "设备快照不一致。");
            if (d.Origin == Origin.Infrastructure) continue;
            Require(n.Id.Length < 200 && Physical.IsMatch(n.Id) && n.Problem == 0 &&
                !d.Children.Any(c => c.Problem != 0), "设备身份不完整或存在故障。");
            if (d.Origin == Origin.ExternalCandidate)
            {
                Require(Policy.Eligible(d) && d.Usb.Accessible == true && d.Usb.Digest.All(Uri.IsHexDigit)
                    && d.Usb.Digest.Any(c => c != '0') && Guid.TryParse(n.Container, out var guid) && guid != Guid.Empty,
                    "外接设备描述符缺失，或存在不支持的外接集线器。");
                var grants = state.Rules.Where(g => Id.Equals(g.Snapshot.Root.Id, n.Id) && g.Live(now)).ToArray();
                Require(grants.Length == 1 && grants[0] is { Scope: "all", Once: false, Until: null } grant &&
                    grant.Created <= now && grant.Snapshot.Fingerprint == d.Fingerprint &&
                    Device.Identify(grant.Snapshot.Root, grant.Snapshot.Children, grant.Snapshot.Usb) == grant.Snapshot,
                    "请拔掉未授权设备。临时授权和部分接口授权不能扩大为整机许可。");
                if (d.Children.Any(FidoCollection))
                {
                    // A composite key may have smart-card and vendor HID functions.
                    // Check every granted interface and its parent. Never admit storage or boot input.
                    Require(d.Usb.Interfaces.All(i => i.EndsWith(" 030000", StringComparison.Ordinal) ||
                            i.EndsWith(" 0B0000", StringComparison.Ordinal)) &&
                        d.Children.Count(FidoCollection) == 1 &&
                        d.Children.Count(c => c.Id.StartsWith(@"HID\", StringComparison.OrdinalIgnoreCase)) <=
                            d.Usb.Interfaces.Count(i => i.EndsWith(" 030000", StringComparison.Ordinal)),
                        "请核对安全密钥的接口和授权。");
                }
            }
            Require(allow.Add(n.Id), "重复设备实例。");
            foreach (var c in d.Children.Where(c => c.Id.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)))
                Require(c.Id.Length < 200 && Interface.IsMatch(c.Id) && Id.Equals(c.Parent, n.Id) &&
                    c.Id.StartsWith(n.Id[..21] + "&MI_", StringComparison.OrdinalIgnoreCase) && allow.Add(c.Id),
                    "复合接口归属不明确。");
        }
        Require(allow.Count <= 512, "设备数量超出支持范围。");
        return new(allow.Order(Id).ToArray(), [@"USB\COMPOSITE", .. Classes.Select(c => @"USB\Class_" + c)],
            devices.Select(d => d.Fingerprint).Order(StringComparer.Ordinal).ToArray());
    }
}

