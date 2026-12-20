namespace Sentinel;

public interface IAuthenticator
{
    Key Register(bool platform);
    Key Verify(Key[] allowed, bool platform);
}

public sealed class WindowsAuthenticator(nint window) : IAuthenticator
{
    public Key Register(bool platform)
    {
        string challenge = WebAuthn.Challenge();
        var created = WebAuthn.Prompt(window, challenge, [], true, platform);
        var key = WebAuthn.Parse(created.Data);
        if (!created.Id.SequenceEqual(key.Id)) throw new UnauthorizedAccessException();
        return Verify([key], platform);
    }
    public Key Verify(Key[] allowed, bool platform)
    {
        if (allowed.Length == 0) throw new UnauthorizedAccessException();
        string challenge = WebAuthn.Challenge();
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var proof = WebAuthn.Prompt(window, challenge, allowed.Select(k => k.Id).ToArray(), false, platform);
        if (timer.Elapsed > TimeSpan.FromSeconds(95)) throw new TimeoutException();
        return WebAuthn.Verify(allowed.Single(k => k.Id.SequenceEqual(proof.Id)), challenge, proof);
    }
}

public sealed class Identity(State state, IAuthenticator windows)
{
    public void Verify()
    {
        if (state.Keys.Count != 0)
        {
            var verified = windows.Verify(state.Keys.ToArray(), false);
            int index = state.Keys.FindIndex(k => k.Id.SequenceEqual(verified.Id));
            if (index < 0) throw new UnauthorizedAccessException();
            state.Keys[index] = verified;
        }
        else VerifyHello();
    }
    void VerifyHello()
    {
        state.Hello = windows.Verify([state.Hello ?? throw new UnauthorizedAccessException()], true);
    }
    public string Enroll(bool hardware, string[] questions, string[] answers)
    {
        if (state.Hello != null || state.Keys.Count != 0 || state.Kit != null) Verify();
        var kit = RecoveryKit.Create(questions, answers, out var code);
        var hello = state.Hello ?? windows.Register(true);
        var key = hardware ? windows.Register(false) : null;
        if (key != null && key.Id.SequenceEqual(hello.Id)) throw new UnauthorizedAccessException();
        state.Keys = key == null ? [] : [key];
        state.Hello = hello;
        state.Kit = kit;
        state.Attempts = new();
        return code;
    }

    public string Recover(string route, string password, string[] answers, DateTimeOffset now)
    {
        if (!state.Enrolled || state.Kit is not { } kit) throw new UnauthorizedAccessException();
        if (!state.Attempts.Ready(now)) throw new TimeoutException();
        bool key = state.Keys.Count > 0;
        bool valid = (key, route) switch
        {
            (true,"hello-password") => kit.PasswordMatches(password),
            (true,"hello-answers") => kit.AnswersMatch(answers),
            (false,"password-answers") => kit.PasswordMatches(password) & kit.AnswersMatch(answers),
            _ => false
        };
        if (!valid)
        {
            state.Attempts.Fail(now);
            throw new UnauthorizedAccessException();
        }
        // Rebind only after both factors succeed. Never grant a general bypass window.
        if (key) VerifyHello();
        var replacement = windows.Register(!key);
        if (key && (state.Keys.Any(k => k.Id.SequenceEqual(replacement.Id)) ||
            state.Hello!.Id.SequenceEqual(replacement.Id))) throw new UnauthorizedAccessException();
        var rotated = kit.Rotate(out var code);
        if (key) state.Keys = [replacement];
        else state.Hello = replacement;
        state.Attempts = new();
        state.Kit = rotated;
        return code;
    }
}

