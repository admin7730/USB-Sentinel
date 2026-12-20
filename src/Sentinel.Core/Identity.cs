namespace Sentinel;

public interface IAuthenticator
{
    Key Register(bool platform);
    Key Verify(Key[] allowed, bool platform);
}

public sealed class WindowsAuthenticator(nint window, CancellationToken token = default, Action<string>? report = null) : IAuthenticator
{
    public Key Register(bool platform)
    {
        token.ThrowIfCancellationRequested();
        report?.Invoke(platform ? "hello-create" : "key-create");
        string challenge = WebAuthn.Challenge();
        var created = WebAuthn.Prompt(window, challenge, [], true, platform, token);
        var key = WebAuthn.Parse(created.Data);
        if (!created.Id.SequenceEqual(key.Id)) throw new UnauthorizedAccessException();
        return Verify([key], platform);
    }
    public Key Verify(Key[] allowed, bool platform)
    {
        token.ThrowIfCancellationRequested();
        report?.Invoke(platform ? "hello-check" : "key-check");
        if (allowed.Length == 0) throw new UnauthorizedAccessException();
        string challenge = WebAuthn.Challenge();
        var timer = System.Diagnostics.Stopwatch.StartNew();
        var proof = WebAuthn.Prompt(window, challenge, allowed.Select(k => k.Id).ToArray(), false, platform, token);
        if (timer.Elapsed > TimeSpan.FromSeconds(95)) throw new TimeoutException();
        return WebAuthn.Verify(allowed.Single(k => k.Id.SequenceEqual(proof.Id)), challenge, proof);
    }
}

public sealed class Identity(State state, IAuthenticator windows, CancellationToken token = default)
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
        token.ThrowIfCancellationRequested();
        var kit = RecoveryKit.Create(questions, answers, out var code);
        token.ThrowIfCancellationRequested();
        bool migrate = hardware && !state.Enrolled && state.Keys.Count > 0;
        if (state.Hello != null || state.Keys.Count != 0 || state.Kit != null) Verify();
        token.ThrowIfCancellationRequested();
        var hello = state.Hello ?? windows.Register(true);
        token.ThrowIfCancellationRequested();
        // The previous profile already has a working USB credential. After verifying
        // possession keep all registered keys instead of asking for a duplicate.
        List<Key> keys = !hardware ? [] : migrate ? [..state.Keys] : [windows.Register(false)];
        token.ThrowIfCancellationRequested();
        if (keys.Any(k => k.Id.SequenceEqual(hello.Id))) throw new UnauthorizedAccessException();
        state.Keys = keys;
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
        token.ThrowIfCancellationRequested();
        if (key) VerifyHello();
        var replacement = windows.Register(!key);
        if (key && (state.Keys.Any(k => k.Id.SequenceEqual(replacement.Id)) ||
            state.Hello!.Id.SequenceEqual(replacement.Id))) throw new UnauthorizedAccessException();
        var rotated = kit.Rotate(out var code);
        token.ThrowIfCancellationRequested();
        if (key) state.Keys = [replacement];
        else state.Hello = replacement;
        state.Attempts = new();
        state.Kit = rotated;
        return code;
    }
}
public static class IdentityWork
{
    // Await the actual operation even on cancellation: the caller must not release
    // ownership of the vault while a previous operation could still change state.
    public static Task<T> Run<T>(Func<T> action, CancellationToken token) => Task.Run(action, token);
    public static Task Verify(Identity identity, CancellationToken token) => Task.Run(identity.Verify, token);
}

