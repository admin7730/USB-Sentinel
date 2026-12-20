using Sentinel;

internal sealed class TestAuthenticator : IAuthenticator
{
    byte next;
    public bool Cancel, RejectProof;
    public int HelloPrompts;
    public Key Register(bool platform)
    {
        if (Cancel) throw new OperationCanceledException();
        return new([++next], [0], [0], 0);
    }
    public Key Verify(Key[] allowed, bool platform)
    {
        if (RejectProof) throw new UnauthorizedAccessException();
        if (platform) HelloPrompts++;
        return allowed.Single();
    }
}
