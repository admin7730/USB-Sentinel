using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;

namespace Sentinel;

public record Node(string Id, string Parent, string Name, string Manufacturer, string Class, string Service,
    string[] Hardware, string[] Compatible, string[] Locations, string Container, int Capabilities, int Address, uint Status, uint Problem);
public record Descriptor(bool? Accessible, string Version, string DeviceClass, string Serial, string Digest, string[] Interfaces);
public enum Origin { Infrastructure, InternalCandidate, ExternalCandidate, Unresolved }
public record Device(Node Root, Node[] Children, Descriptor Usb, Origin Origin, string Port, string VidPid, string Fingerprint)
{
    public static Device Identify(Node n, Node[] children, Descriptor usb)
    {
        string port = n.Locations.FirstOrDefault() ?? "";
        bool hub = n.Id.StartsWith(@"USB\ROOT_HUB", StringComparison.OrdinalIgnoreCase);
        bool known = n.Capabilities >= 0 && port.Length != 0 && n.Container != "" && n.Parent.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase);
        bool removable = (n.Capabilities & 4) != 0;
        var kind = hub ? Origin.Infrastructure : !known || usb.Accessible != removable ? Origin.Unresolved :
            removable ? Origin.ExternalCandidate : Origin.InternalCandidate;
        string hash = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            n.Id,
            n.Container,
            n.Parent,
            port,
            n.Hardware,
            n.Compatible,
            n.Class,
            n.Service,
            usb,
            functions = children.OrderBy(c => c.Id, StringComparer.Ordinal).Select(c => new { c.Id, c.Parent, c.Class, c.Hardware, c.Compatible, c.Service })
        })));
        return new(n, children, usb, kind, port, Regex.Match(n.Id, @"VID_[0-9A-F]{4}&PID_[0-9A-F]{4}", RegexOptions.IgnoreCase).Value, hash);
    }
}
public static partial class Inventory
{
    const string CM = "cfgmgr32.dll";
    [DllImport(CM, CharSet = CharSet.Unicode)] static extern int CM_Get_Device_ID_List_SizeW(out int count, string? filter, int flags);
    [DllImport(CM, CharSet = CharSet.Unicode)] static extern int CM_Get_Device_ID_ListW(string? filter, char[] ids, int count, int flags);
    [DllImport(CM, CharSet = CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out uint dev, string id, int flags);
    [DllImport(CM)] static extern int CM_Get_Parent(out uint parent, uint dev, int flags);
    [DllImport(CM, CharSet = CharSet.Unicode)] static extern int CM_Get_Device_IDW(uint dev, StringBuilder s, int size, int flags);
    [DllImport(CM)] static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint dev, int flags);
    [DllImport(CM)] static extern int CM_Get_DevNode_Registry_PropertyW(uint dev, int property, out int type, byte[]? data, ref int len, int flags);
    [DllImport(CM, CharSet = CharSet.Unicode)] static extern int CM_Get_Device_Interface_ListW(ref Guid guid, string id, char[] data, int size, int flags);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string path, uint access, int share, nint security, int creation, int flags, nint template);
    [DllImport("kernel32")] static extern bool DeviceIoControl(SafeFileHandle h, int code, byte[] input, int size, [Out] byte[] output, int cap, out int count, nint ov);
    static Node Read(string id, uint dev, string parent)
    {
        byte[] Property(int key)
        {
            int size = 0;
            CM_Get_DevNode_Registry_PropertyW(dev, key, out _, null, ref size, 0);
            if (size <= 0 || size > 65536) return [];
            byte[] bytes = new byte[size];
            return CM_Get_DevNode_Registry_PropertyW(dev, key, out _, bytes, ref size, 0) == 0 ? bytes : [];
        }
        string[] List(int key) => Encoding.Unicode.GetString(Property(key)).Split('\0', StringSplitOptions.RemoveEmptyEntries);
        string Str(int key) => List(key).FirstOrDefault() ?? "";
        int Num(int key) => Property(key) is { Length: 4 } b ? BitConverter.ToInt32(b) : -1;
        CM_Get_DevNode_Status(out var status, out var problem, dev, 0);
        return new(id, parent, List(13).FirstOrDefault() ?? Str(1), Str(12), Str(8), Str(5), List(2), List(3), List(36), Str(37), Num(16), Num(29), status, problem);
    }
    static SafeFileHandle? OpenHub(Node n)
    {
        if (n.Address is < 1 or > 255 || !n.Parent.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)) return null;
        Guid hub = new("f18a0e88-c30c-11d0-8815-00a0c906bed8");
        char[] path = new char[4096];
        if (CM_Get_Device_Interface_ListW(ref hub, n.Parent, path, path.Length, 0) != 0 || path[0] == 0) return null;
        return CreateFileW(new string(path).Split('\0')[0], 0, 3, 0, 3, 0, 0);
    }
    static Descriptor Inspect(Node n)
    {
        Descriptor empty = new(null, "", "", "", "", []);
        using var h = OpenHub(n);
        if (h == null || h.IsInvalid) return empty;
        byte[] Query(int function, int type = 0, int index = 0, int language = 0, int length = 4096)
        {
            byte[] input = new byte[length], output = new byte[length];
            BitConverter.GetBytes(n.Address).CopyTo(input, 0);
            if (type != 0)
            {
                input[4] = 128; input[5] = 6; input[6] = (byte)index; input[7] = (byte)type;
                BitConverter.GetBytes((ushort)language).CopyTo(input, 8);
                BitConverter.GetBytes((ushort)(length - 12)).CopyTo(input, 10);
            }
            return DeviceIoControl(h, 0x220000 | (function << 2), input, length, output, length, out int got, 0) && got <= length ? output[..got] : [];
        }
        var p = Query(278);
        bool? external = p.Length >= 12 ? (p[8] & 1) != 0 : null;
        var d = Query(274);
        if (d.Length < 22 || d[4] != 18 || d[5] != 1) return empty with { Accessible = external };
        string pair = $"VID_{BitConverter.ToUInt16(d, 12):X4}&PID_{BitConverter.ToUInt16(d, 14):X4}";
        if (!n.Id.Contains(pair, StringComparison.OrdinalIgnoreCase)) return empty;
        string serial = "";
        if (d[20] != 0)
        {
            var lang = Query(260, 3, 0, 0, 267);
            if (lang.Length >= 16)
            {
                var s = Query(260, 3, d[20], BitConverter.ToUInt16(lang, 14), 267);
                if (s.Length >= 14 && s[13] == 3 && s[12] >= 2 && s[12] + 12 <= s.Length) serial = Encoding.Unicode.GetString(s, 14, s[12] - 2);
            }
        }
        List<string> interfaces = [];
        var config = Query(260, 2, 0, 0, 65547);
        string digest = "";
        if (config.Length >= 21 && config[13] == 2 && config.Length == 12 + BitConverter.ToUInt16(config, 14) && d[21] == 1)
        {
            int pos = 12;
            while (pos + 2 <= config.Length && config[pos] >= 2 && pos + config[pos] <= config.Length)
            {
                if (config[pos + 1] == 4 && config[pos] >= 9)
                    interfaces.Add($"{config[pos + 2]:X2}.{config[pos + 3]:X2} {Convert.ToHexString(config, pos + 5, 3)}");
                pos += config[pos];
            }
            if (pos == config.Length && interfaces.Count > 0) digest = Convert.ToHexString(SHA256.HashData((byte[])[.. d[4..22], .. config[12..]]));
        }
        return new(external, $"{d[7]:X}.{d[6]:X2}", Convert.ToHexString(d, 8, 3), serial, digest, interfaces.ToArray());
    }
    public static Device[] Scan()
    {
        const int present = 0x100;
        if (CM_Get_Device_ID_List_SizeW(out int size, null, present) != 0) throw new IOException("PnP size");
        char[] list = new char[size];
        if (CM_Get_Device_ID_ListW(null, list, size, present) != 0) throw new IOException("PnP inventory changed");
        var all = new Dictionary<string, (uint dev, string parent)>(StringComparer.OrdinalIgnoreCase);
        foreach (string id in new string(list).Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            if (CM_Locate_DevNodeW(out var dev, id, 0) != 0) continue;
            StringBuilder sb = new(512);
            if (CM_Get_Parent(out var parent, dev, 0) == 0) CM_Get_Device_IDW(parent, sb, 512, 0);
            all[id] = (dev, sb.ToString());
        }
        var lookup = all.Keys.ToLookup(k => all[k].parent, StringComparer.OrdinalIgnoreCase);
        bool Physical(string k) => k.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) && !k.Split('\\')[1].Contains("&MI_", StringComparison.OrdinalIgnoreCase);
        List<Device> result = [];
        foreach (var key in all.Keys.Where(Physical))
        {
            var node = Read(key, all[key].dev, all[key].parent);
            Queue<string> queue = new(lookup[key]);
            List<Node> children = [];
            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            while (queue.TryDequeue(out string? child))
            {
                if (child.StartsWith("BTH", StringComparison.OrdinalIgnoreCase) || Physical(child) || !seen.Add(child)) continue;
                children.Add(Read(child, all[child].dev, all[child].parent));
                foreach (var next in lookup[child]) queue.Enqueue(next);
            }
            result.Add(Device.Identify(node, children.ToArray(), Inspect(node)));
        }
        if (!result.Any(x => x.Origin == Origin.Infrastructure)) throw new IOException("USB root missing");
        return result.OrderBy(x => x.Port).ToArray();
    }
}

