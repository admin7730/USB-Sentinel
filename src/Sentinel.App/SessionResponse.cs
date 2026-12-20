using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Input;
using Forms = System.Windows.Forms;
namespace Sentinel.App;

// Ordinary user-desktop warning. No secure desktop, input hook, workstation lock or login prompt.
internal sealed class SessionResponse
{
    [DllImport("user32.dll")] static extern bool SetWindowPos(nint hwnd, nint after, int x, int y, int w, int h, uint flags);
    readonly List<Window> covers = [];
    public void Clear()
    {
        foreach (var window in covers.ToArray()) window.Close();
        covers.Clear();
    }
    public void Apply(Violation incident, Action stop)
    {
        Clear();
        if (incident.Ids.Length == 0) return;
        foreach (var screen in Forms.Screen.AllScreens)
        {
            var panel = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            void Line(string text, double size, Brush color) => panel.Children.Add(new TextBlock { Text = text,
                FontFamily = new FontFamily("Microsoft YaHei UI"), FontSize = size, Foreground = color,
                TextAlignment = TextAlignment.Center, Margin = new Thickness(0, 12, 0, 12) });
            Line("USB   S E N T I N E L", 18, Brushes.Silver);
            Line(incident.Started ? "检测到违规外联，设备可能仍在运行" : "由于违规外联，此电脑已被阻断", 42, Brushes.White);
            Line("请拔出未经授权的 USB 设备", 30, Brushes.White);
            Line($"检测到 {incident.Ids.Length} 台陌生设备   ·   桌面提示层，设备隔离结果待核实", 16, Brushes.Silver);
            Line("Esc  返回桌面", 15, Brushes.Gray);
            var cancel = new Button { Content = "结束本次测试", Padding = new Thickness(16,8,16,8), HorizontalAlignment = HorizontalAlignment.Center };
            cancel.Click += (_,_) => stop();
            panel.Children.Add(cancel);
            var cover = new Window { Title = "USB 哨兵 · 违规外联", Background = Brushes.Black, WindowStyle = WindowStyle.None,
                ResizeMode = ResizeMode.NoResize, Topmost = true, Content = new Viewbox { Child = panel, Margin = new Thickness(50),
                    StretchDirection = StretchDirection.DownOnly }, ShowInTaskbar = true };
            cover.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) Clear(); };
            cover.Closed += (_,_) => covers.Remove(cover);
            covers.Add(cover);
            var bounds = screen.Bounds;
            cover.Show();
            if (!SetWindowPos(new WindowInteropHelper(cover).Handle, -1, bounds.X, bounds.Y, bounds.Width, bounds.Height, 0x50))
                throw new InvalidOperationException("无法放置提示窗口。");
        }
    }
}

