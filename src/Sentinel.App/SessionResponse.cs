using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Forms = System.Windows.Forms;
namespace Sentinel.App;

// User desktop notification. Opening settings does not change policy.
internal sealed class SessionResponse
{
    [DllImport("user32.dll", SetLastError = true)]
    static extern bool SetWindowPos(nint hwnd, nint after, int x, int y, int w, int h, uint flags);
    readonly Dictionary<string,Window> covers = [];
    readonly HashSet<Window> retiring = [];
    Notice? current;
    public Window? Owner => covers.Values.FirstOrDefault();
    public event Action? Manage;
    bool managing;
    public void ShowSettings()
    {
        if (current == null) return;
        managing = true;
        foreach (var window in covers.Values) window.Topmost = false;
    }
    public void ReturnToWarning()
    {
        managing = false;
        foreach (var window in covers.Values) window.Topmost = true;
    }
    static SolidColorBrush Ink(string color) => new((Color)ColorConverter.ConvertFromString(color));
    static LinearGradientBrush Metal(string top, string bottom) =>
        new(Ink(top).Color,Ink(bottom).Color,90);
    static readonly Lazy<DrawingImage> Emblem = new(() =>
    {
        var badge = new DrawingGroup();
        using (var dc = badge.Open())
        {
            var center = new Point(225,225);
            void Disc(double radius,Brush? fill,Brush stroke,double width) =>
                dc.DrawEllipse(fill,new Pen(stroke,width),center,radius,radius);
            var rim = Metal("#FBFDFF","#849CBB");
            Disc(212,Metal("#33567A","#091932"),rim,3);
            Disc(204,Metal("#173D69","#0B1E39"),Ink("#688EB8"),1);
            for (var i=0;i<96;i++)
            {
                dc.PushTransform(new RotateTransform(3.75*i,225,225));
                dc.DrawLine(new Pen(Ink(i%8==0?"#D6E9FF":"#688EB8"),i%8==0?2:1),
                    new Point(225,28),new Point(225,i%8==0?41:35));
                dc.Pop();
            }
            Disc(177,Metal("#194778","#061328"),Ink("#789AC3"),1.4);
            Disc(169,null,Ink("#102B4B"),2);
            // The client shield and USB glyph are drawn at the display's native DPI.
            dc.PushTransform(new TranslateTransform(85,85));
            dc.PushTransform(new ScaleTransform(2.5,2.5));
            dc.DrawGeometry(rim,null,Geometry.Parse("M56 5 Q77 15 99 20 L99 52 Q99 85 56 107 Q13 85 13 52 L13 20 Q35 15 56 5Z"));
            dc.DrawGeometry(Metal("#1D4875","#071931"),new Pen(Ink("#0B213C"),1.6),
                Geometry.Parse("M56 12 Q71 20 92 25 L92 51 Q92 82 56 99 Q20 82 20 51 L20 25 Q41 20 56 12Z"));
            var line = new Pen(Metal("#FFFFFF","#ABCEEF"),5) {
                StartLineCap=PenLineCap.Round,EndLineCap=PenLineCap.Round,LineJoin=PenLineJoin.Round };
            dc.DrawGeometry(null,line,Geometry.Parse("M56 78 V32 M49 39 L56 31 L63 39 M38 48 V58 L56 68 L74 58 V48"));
            dc.DrawEllipse(Ink("#F5FBFF"),null,new Point(38,48),5,5);
            dc.DrawRoundedRectangle(Ink("#F5FBFF"),null,new Rect(69,43,10,10),1.5,1.5);
            dc.DrawEllipse(Ink("#C5DAEB"),null,new Point(56,79),5.5,5.5);
            dc.Pop();
            dc.Pop();
        }
        var result = new DrawingImage(badge);
        result.Freeze();
        return result;
    });

    FrameworkElement Content(Notice state)
    {
        var navy = Ink("#081930");
        var panel = new Grid { Width = 1600, Height = 896 };
        panel.Children.Add(new Image { Source=Emblem.Value, Width=404, Height=404,
            VerticalAlignment=VerticalAlignment.Top, Margin=new Thickness(0,122,0,0) });
        TextBlock Text(string label, double size, double y, Brush brush, bool bold = false)
        {
            var element = new TextBlock { Text = label, Foreground = brush, FontSize = size,
                FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI"),
                FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0,y,0,0), TextAlignment = TextAlignment.Center };
            panel.Children.Add(element);
            return element;
        }
        var brand = Text("USB 哨兵   /   USB SENTINEL     ·     本机防护", 21, 35, Brushes.White, true);
        brand.HorizontalAlignment = HorizontalAlignment.Left;
        brand.Margin = new Thickness(44,35,0,0);
        var settings = new Button { Content = "管理防护  /  Manage protection", Padding = new Thickness(18,9,18,9),
            FontSize = 18, Foreground = Brushes.White, Background = navy, BorderBrush = Brushes.SlateGray,
            HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0,28,38,0) };
        settings.Click += (_,_) => Manage?.Invoke();
        panel.Children.Add(settings);
        string status = state.Failed ? "未能弹出，请先停止读写  /  Eject failed. Stop transfers before unplugging."
            : state.Pending ? "正在请求安全弹出  /  Requesting safe removal"
            : state.RemovedFromWindows ? "已安全弹出，请从接口拔出  /  Ejected. Unplug the device."
            : state.Started ? "设备可能仍可用  /  Device may still be active"
            : "请移除外接设备  /  Disconnect external devices";
        Text($"{state.Devices}  ·  {status}", 23, 610, new SolidColorBrush(Color.FromRgb(251,204,121)),true);
        Text("检测到违规外联，请拔出不受信任或未登记的外接设备。", 36, 666, Brushes.White,true);
        Text("An unauthorized USB connection was detected.\nUnplug any untrusted or unregistered external devices.",
            26, 729, new SolidColorBrush(Color.FromRgb(207,222,245)));
        Text("拔出后提示自动消失  /  This notice closes after removal",18, 843, Brushes.LightSteelBlue);
        var background = new RadialGradientBrush
        {
            Center = new Point(.5,.35), GradientOrigin = new Point(.5,.35), RadiusX=.60, RadiusY=.76,
            GradientStops = new GradientStopCollection
            {
                new(Ink("#205182").Color,0),new(Ink("#102C50").Color,.42),
                new(Ink("#091B36").Color,.72),new(Ink("#030917").Color,1)
            }
        };
        return new Border { Background=background, Child = new Viewbox { Child=panel,Stretch=Stretch.Uniform } };
    }

    Window MakeWindow(string id)
    {
        var cover = new Window { Title = "USB 哨兵 · 违规外联", Background = new SolidColorBrush(Color.FromRgb(3,8,19)),
            WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize, Topmost = true,
            ShowActivated = false, ShowInTaskbar = false, WindowStartupLocation = WindowStartupLocation.Manual };
        cover.Closing += (_,e) =>
        {
            if (current != null && !retiring.Contains(cover) && !cover.Dispatcher.HasShutdownStarted)
                e.Cancel = true;
        };
        covers.Add(id,cover);
        return cover;
    }
    void Retire(string id)
    {
        if (!covers.Remove(id,out var window)) return;
        retiring.Add(window);
        try { window.Close(); }
        finally { retiring.Remove(window); }
    }
    public void Clear()
    {
        managing = false;
        current = null;
        foreach (var id in covers.Keys.ToArray()) Retire(id);
    }
    public void Apply(Notice notice)
    {
        if (notice.Devices == 0) { Clear(); return; }
        var screens = Forms.Screen.AllScreens.OrderByDescending(s => s.Primary).ToArray();
        var changed = notice != current;
        current = notice;
        foreach (var id in covers.Keys.Where(k => !screens.Any(s => s.DeviceName == k)).ToArray()) Retire(id);
        foreach (var screen in screens)
        {
            if (!covers.TryGetValue(screen.DeviceName,out var window))
            {
                window = MakeWindow(screen.DeviceName);
                window.Topmost = !managing;
                window.ShowActivated = screen.Primary && !managing;
                window.Content = Content(notice);
                var bounds = screen.Bounds;
                var helper = new WindowInteropHelper(window);
                helper.EnsureHandle();
                SetWindowPos(helper.Handle,managing ? -2 : -1,bounds.X,bounds.Y,bounds.Width,bounds.Height,0x10);
                window.Show();
            }
            else if (changed) window.Content = Content(notice);
            var b = screen.Bounds;
            // Cover the full monitor, including the taskbar, in physical pixels.
            // Don't keep taking keyboard focus or interfere with the secure desktop.
            if (!SetWindowPos(new WindowInteropHelper(window).Handle,-1,b.X,b.Y,b.Width,b.Height,managing ? 0x54u : 0x50u))
                throw new InvalidOperationException("无法放置提示窗口。");
        }
    }

#if UI_CAPTURE
    // Test native Close requests with a hidden window, without showing it.
    public static void CheckCloseLifecycle()
    {
        var probe = new SessionResponse { current = new Notice(1,true,false,false,false) };
        var w = probe.MakeWindow("test");
        var closed = false;
        w.Closed += (_,_) => closed = true;
        new WindowInteropHelper(w).EnsureHandle();
        w.Close();
        if (closed || w.IsVisible || !w.Topmost) throw new InvalidDataException("Unexpected warning close");
        probe.Clear();
        if (!closed || probe.Owner != null) throw new InvalidDataException("Warning not released");
    }

    // Render only the content in memory, never create a visible cover for tests.
    public static void Preview(string path, Notice notice, int width, int height)
    {
        var element = new Grid { Background = new SolidColorBrush(Color.FromRgb(3,8,19)) };
        element.Children.Add(new SessionResponse().Content(notice));
        element.Measure(new Size(width,height));
        element.Arrange(new Rect(0,0,width,height));
        element.UpdateLayout();
        var bitmap = new RenderTargetBitmap(width,height,96,96,PixelFormats.Pbgra32);
        bitmap.Render(element);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        encoder.Save(file);
    }
#endif
}

