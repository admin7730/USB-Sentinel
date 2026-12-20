using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
namespace Sentinel;

public sealed class Vault : IDisposable
{
    static Vault() => SQLitePCL.raw.SetProvider(new SQLitePCL.SQLite3Provider_winsqlite3());
    readonly SqliteConnection db;
    readonly FileStream exclusive;
    record Envelope(State State, byte[] Key, byte[] Head, long Sequence);
    Envelope envelope;
    public State State => envelope.State;
    public readonly List<Entry> Recent = [];
    static byte[] Encrypt<T>(T value) => ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(value), null, DataProtectionScope.CurrentUser);
    static T Decode<T>(byte[] data) => JsonSerializer.Deserialize<T>(ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser))!;
    public Vault(string folder)
    {
        Directory.CreateDirectory(folder);
        exclusive = new(Path.Combine(folder, "audit.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var path = Path.Combine(folder, "sentinel.db");
        bool fresh = !File.Exists(path);
        db = new(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        try
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;";
            cmd.ExecuteNonQuery();
            if (fresh)
            {
                cmd.CommandText = "CREATE TABLE config(id INTEGER PRIMARY KEY, value BLOB NOT NULL);CREATE TABLE journal(seq INTEGER PRIMARY KEY, body BLOB NOT NULL)";
                cmd.ExecuteNonQuery();
                envelope = new(new(), RandomNumberGenerator.GetBytes(32), new byte[32], 0);
                Save([]);
            }
            else
            {
                cmd.CommandText = "PRAGMA quick_check";
                if ((string?)cmd.ExecuteScalar() != "ok") throw new InvalidDataException("SQLite");
                cmd.CommandText = "SELECT value FROM config WHERE id=1";
                envelope = Decode<Envelope>((byte[])cmd.ExecuteScalar()!);
                cmd.CommandText = "SELECT seq,body FROM journal ORDER BY seq";
                using var rows = cmd.ExecuteReader();
                byte[] head = new byte[32]; long seq = 0;
                while (rows.Read())
                {
                    if (rows.GetInt64(0) != ++seq) throw new InvalidDataException("sequence");
                    var body = (byte[])rows[1];
                    head = Link(head, body);
                    if (seq > envelope.Sequence - 2000) Recent.Insert(0, Decode<Entry>(body));
                }
                if (seq != envelope.Sequence || !CryptographicOperations.FixedTimeEquals(head, envelope.Head)) throw new CryptographicException("journal");
            }
        }
        catch { db.Dispose(); exclusive.Dispose(); throw; }
    }
    byte[] Link(byte[] head, byte[] body) => HMACSHA256.HashData(envelope.Key, (byte[])[.. head, .. body]);
    public void Save(List<Entry> events)
    {
        using var tx = db.BeginTransaction();
        using var cmd = db.CreateCommand(); cmd.Transaction = tx;
        var head = envelope.Head; long seq = envelope.Sequence;
        foreach (var item in events)
        {
            var body = Encrypt(item); head = Link(head, body);
            cmd.CommandText = "INSERT INTO journal VALUES($id,$body)";
            cmd.Parameters.AddWithValue("$id", ++seq); cmd.Parameters.AddWithValue("$body", body);
            cmd.ExecuteNonQuery(); cmd.Parameters.Clear();
        }
        var next = envelope with { Head = head, Sequence = seq };
        cmd.CommandText = "INSERT OR REPLACE INTO config VALUES(1,$body)";
        cmd.Parameters.AddWithValue("$body", Encrypt(next)); cmd.ExecuteNonQuery(); tx.Commit();
        envelope = next;
        foreach (var e in events) Recent.Insert(0, e);
        if (Recent.Count > 2000) Recent.RemoveRange(2000, Recent.Count - 2000);
        events.Clear();
    }
    public void Dispose() { db.Dispose(); exclusive.Dispose(); }
}


