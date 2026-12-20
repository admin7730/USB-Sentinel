namespace Sentinel.App;
internal static class Preview
{
    internal static View View()
    {
        var state = new State();
        var manager = new Manager(state);
        Device Sample(string name, string kind, int port, bool ext)
        {
            var n = new Node(@"USB\VID_1234&PID_000" + port + @"\SAMPLE", @"USB\ROOT_HUB30\DEMO", name, "Demo", kind, "",
                [], [], ["USBROOT(0)#USB(" + port + ")"], Guid.Empty.ToString(), ext ? 4 : 0, port, 8, 0);
            return Device.Identify(n, [], new(ext, "3.20", "000000", "", new string('A',64), ["00.00 080650"]));
        }
        var hub = new Node(@"USB\ROOT_HUB30\DEMO","", "USB Root Hub 3.0", "", "USB", "", [], [], [], "", 0, 0, 8, 0);
        manager.Scan([Device.Identify(hub, [], new(null, "", "", "", "", [])), Sample("USB Flash Drive", "DiskDrive", 1, true), Sample("Face Camera", "Camera", 2, false),
            Sample("Bluetooth Adapter", "Bluetooth", 3, false), Sample("USB Optical Mouse", "Mouse", 4, true)]);
        return manager.Snapshot(manager.Events.ToArray());
    }
}

