using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
namespace Sentinel;

public sealed record RecoveryKit(string[] Questions, byte[] Salt, byte[] PasswordHash, byte[] AnswersHash)
{
    static string Normalize(string value) => value.Trim().Normalize(NormalizationForm.FormKC).ToUpperInvariant();
    static byte[] Derive(string value, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(value, salt, 600000, HashAlgorithmName.SHA256, 32);
    static string Answers(string[] values) => JsonSerializer.Serialize(values.Select(Normalize));
    static string Password(string code) => Normalize(code).Replace("-", "").Replace(" ", "");
    public static RecoveryKit Create(string[] questions, string[] answers, out string code)
    {
        if (questions.Length != 3 || answers.Length != 3 ||
            questions.Any(q => Normalize(q).Length is < 3 or > 80) ||
            answers.Any(a => Normalize(a).Length is < 2 or > 128) ||
            questions.Select(Normalize).Distinct().Count() != 3 ||
            answers.Select(Normalize).Distinct().Count() != 3)
            throw new ArgumentException("Three distinct questions and answers are required");
        var salt = RandomNumberGenerator.GetBytes(32);
        var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        code = string.Join("-", raw.Chunk(5).Select(c => new string(c)));
        return new(questions.Select(x=>x.Trim()).ToArray(), salt, Derive("password/" + raw, salt), Derive("answers/" + Answers(answers), salt));
    }
    public RecoveryKit Rotate(out string code)
    {
        var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        code = string.Join("-", raw.Chunk(5).Select(c => new string(c)));
        return this with { PasswordHash = Derive("password/" + raw, Salt) };
    }
    public bool PasswordMatches(string code) => code.Length <= 96 && CryptographicOperations.FixedTimeEquals(PasswordHash, Derive("password/" + Password(code), Salt));
    public bool AnswersMatch(string[] answers) => answers.Length == 3 && answers.All(x => x.Length <= 128) &&
        CryptographicOperations.FixedTimeEquals(AnswersHash, Derive("answers/" + Answers(answers), Salt));
}

public class Throttle
{
    public int Count { get; set; }
    public DateTimeOffset Next { get; set; }
    public bool Ready(DateTimeOffset now) => now >= Next;
    public void Fail(DateTimeOffset now) { Count = Math.Min(10, Count + 1); Next = now.AddSeconds(Math.Min(900, 1 << Count)); }
}
