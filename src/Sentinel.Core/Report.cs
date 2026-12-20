using System.Text.Json;
namespace Sentinel;

public static class Report
{
    public static string Export(Entry[] rows, string format)
    {
        string Clean(string v) => v.ReplaceLineEndings(" ").Replace('\t', ' ');
        string Field(string v)
        {
            var value = Clean(v);
            if (value.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@') value = "'" + value;
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }
        return format switch
        {
            "JSON" => JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }),
            "CSV" => "Time,Kind,Level,Target,Detail\r\n" + string.Join("\r\n", rows.Select(e => string.Join(",", new[] { e.Time.ToString("O"), e.Kind, e.Level, e.Target, e.Detail }.Select(Field)))),
            _ => "USB Sentinel  /  设备与防护事件\r\n" + string.Join("\r\n", rows.Select(e => $"{e.Time.LocalDateTime:G}  [{e.Level}]  {e.Kind}  {Clean(e.Target)}  {Clean(e.Detail)}"))
        };
    }
}
