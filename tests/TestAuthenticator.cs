using Sentinel;

internal sealed class TestAuthenticator : IAuthenticator
{
    byte next;
    public bool Cancel, RejectProof;
    public int HelloPrompts, KeyVerifications, KeyCreates, HelloCreates;
    public Action? WaitForUser;
    public Key Register(bool platform)
    {
        if (platform) ++HelloCreates; else ++KeyCreates;
        if (Cancel) throw new OperationCanceledException();
        return new([++next], [0], [0], 0);
    }
    public Key Verify(Key[] allowed, bool platform)
    {
        WaitForUser?.Invoke();
        if (!platform) ++KeyVerifications;
        if (RejectProof) throw new UnauthorizedAccessException();
        if (platform) HelloPrompts++;
        return allowed.Single();
    }
}
