using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
namespace Sentinel.App;

internal static class RecoveryCard
{
    public static void Show(Window owner, string password)
    {
        var panel = new StackPanel { Margin = new Thickness(34) };
        var window = new Window { Title = "USB 哨兵 · 恢复密码", WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = owner, Content = panel, Width = 570, SizeToContent = SizeToContent.Height,
            Background = new SolidColorBrush(Color.FromRgb(25,25,28)), Foreground = Brushes.White,
            ResizeMode = ResizeMode.NoResize, ShowInTaskbar = true, ShowActivated = true };
        string text = password[..23] + "\n" + password[24..];
        StackPanel Card(bool print)
        {
            var page = new StackPanel { Margin = new Thickness(print ? 32 : 0) };
            void Add(string s, double size, bool mono = false) => page.Children.Add(new TextBlock {
                Text = s, FontSize = size, Foreground = print ? Brushes.Black : Brushes.White,
                FontFamily = new FontFamily(mono ? "Consolas" : "Microsoft YaHei UI"), TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 8, 0, 10) });
            Add("USB Sentinel    /    恢复密码", 23);
            Add(text, 25, true);
            Add("请离线保管，输入时连续填写两行。恢复成功或重新绑定后旧密码失效。", 14);
            return page;
        }
        panel.Children.Add(Card(false));
        var print = new Button { Content = "打印恢复卡…", Padding = new Thickness(12), Margin = new Thickness(0, 16, 0, 8) };
        print.Click += (_, _) =>
        {
            try
            {
                var dialog = new PrintDialog();
                if (dialog.ShowDialog() != true) return;
                var visual = new Viewbox { Child = Card(true), StretchDirection = StretchDirection.DownOnly };
                var size = new Size(dialog.PrintableAreaWidth, dialog.PrintableAreaHeight);
                visual.Measure(size); visual.Arrange(new Rect(visual.DesiredSize)); visual.UpdateLayout();
                dialog.PrintVisual(visual, "USB Sentinel Recovery");
            }
            catch { MessageBox.Show(window, "未完成打印。请重新选择打印机或手写保存。"); }
        };
        panel.Children.Add(print);
        var confirm = new Button { Content = "我已保存，关闭后无法再次查看", Padding = new Thickness(12) };
        confirm.Click += (_, _) => window.DialogResult = true;
        panel.Children.Add(confirm);
        window.ContentRendered += (_, _) => { window.Activate(); confirm.Focus(); };
        window.ShowDialog();
    }
}

