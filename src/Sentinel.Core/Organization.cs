using System.Runtime.InteropServices;

namespace Sentinel.NativeLab;

internal static class Organization
{
    [DllImport("netapi32.dll")]
    static extern int NetGetJoinInformation(nint server, out nint name, out int status);
    [DllImport("netapi32.dll")]
    static extern int NetApiBufferFree(nint buffer);
    [DllImport("netapi32.dll")]
    static extern int NetGetAadJoinInformation(nint tenant, out nint info);
    [DllImport("netapi32.dll")]
    static extern void NetFreeAadJoinInformation(nint info);
    [DllImport("MDMRegistration.dll")]
    static extern int IsDeviceRegisteredWithManagement(out int enrolled, int size, nint upn);

    internal static bool Standalone(int joinResult, int status, int aadResult, bool workAccount, int mdmResult, int enrolled)
        => joinResult == 0 && status is 1 or 2 && aadResult == 0 && !workAccount && mdmResult == 0 && enrolled == 0;

    internal static void Check()
    {
        int domain = NetGetJoinInformation(0, out var name, out var status);
        if (name != 0) NetApiBufferFree(name);
        int aad = NetGetAadJoinInformation(0, out var info);
        if (info != 0) NetFreeAadJoinInformation(info);
        int mdm = IsDeviceRegisteredWithManagement(out var enrolled, 0, 0);
        if (!Standalone(domain, status, aad, info != 0, mdm, enrolled))
            throw new InvalidOperationException("存在域、工作账户、设备管理或管理状态未知，拒绝实验。");
    }
}

