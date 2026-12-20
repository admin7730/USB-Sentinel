using System.Runtime.InteropServices;
using System.Text;
using Sentinel.NativeLab;

namespace Sentinel;

public static partial class Inventory
{
    internal static bool? ParsePort(int index, ReadOnlySpan<byte> bytes)
    {
        // USB_NODE_CONNECTION_INFORMATION_EX is packed with alignment 1.
        const int statusOffset = 4 + 18 + 3 + 2 + 4;
        if (bytes.Length < statusOffset + 4 || BitConverter.ToInt32(bytes) != index) return null;
        return BitConverter.ToUInt32(bytes[statusOffset..]) != 0;
    }

#if !REGISTRY_FIXTURE
    public static bool? Connected(Node n)
    {
        using var h = OpenHub(n);
        if (h == null || h.IsInvalid) return null;
        byte[] input = new byte[4096], output = new byte[4096];
        BitConverter.GetBytes(n.Address).CopyTo(input,0);
        return DeviceIoControl(h, 0x220000 | (274 << 2), input, input.Length, output, output.Length, out int got,0)
            && got >= 0 && got <= output.Length ? ParsePort(n.Address,output.AsSpan(0,got)) : null;
    }

    [DllImport(CM, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int CM_Request_Device_EjectW(uint device, out int vetoType, StringBuilder vetoName, int length, int flags);

    // Normal Windows "Safely remove" only. Never dismount a volume, force removal,
    // disable a device, or fall back to a parent hub on failure.
    public static EjectResult RequestSafeRemoval(NativeUsbPolicy plan, Device expected, CancellationToken token)
    {
        if (token.IsCancellationRequested || !StorageGuard.Eligible(plan, expected) || !PolicySession.Intact())
            return EjectResult.Changed;
        var n = expected.Root;
        if (CM_Locate_DevNodeW(out var before,n.Id,0) != 0) return EjectResult.Changed;
        var current = Scan().SingleOrDefault(d => d.Root.Id == n.Id);
        if (current == null || current.Fingerprint != expected.Fingerprint || current.Root.Address != n.Address ||
            !StorageGuard.Eligible(plan,current) || Connected(current.Root) != true ||
            CM_Locate_DevNodeW(out var dev,n.Id,0) != 0 || dev != before ||
            CM_Get_DevNode_Status(out var status,out var problem,dev,0) != 0 || problem != 0 ||
            (status & 0x4008) != 0x4008 || token.IsCancellationRequested || !PolicySession.Intact())
            return EjectResult.Changed;
        var name = new StringBuilder(512);
        int cr = CM_Request_Device_EjectW(dev, out int veto, name, name.Capacity, 0);
        return cr == 0 ? EjectResult.Accepted : veto != 0 ? EjectResult.Vetoed : EjectResult.Failed;
    }
#endif
}
