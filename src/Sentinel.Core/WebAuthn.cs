using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
namespace Sentinel;

public record Key(byte[] Id, byte[] X, byte[] Y, uint Counter)
{
    public string Label => Convert.ToHexString(SHA256.HashData(Id))[..16];
}
public record Proof(byte[] Id, byte[] Data, byte[] Signature);
public static class WebAuthn
{
    const string Rp = "usb-sentinel.localhost", Dll = "webauthn.dll";
    public static string Challenge() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    public static byte[] Client(string challenge, bool create = false) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        type = create ? "webauthn.create" : "webauthn.get",
        challenge,
        origin = "https://" + Rp,
        crossOrigin = false
    });
    static void Require(bool ok) { if (!ok) throw new CryptographicException("WebAuthn rejected"); }
    static uint Flags(byte[] data, bool enroll)
    {
        Require(data.Length >= 37 && data.Length < 16384 && data.AsSpan(0, 32).SequenceEqual(SHA256.HashData(Encoding.UTF8.GetBytes(Rp))));
        Require((data[32] & 0x1d) == 5 && ((data[32] & 64) != 0) == enroll);
        return BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(33));
    }
    public static Key Parse(byte[] data)
    {
        var count = Flags(data, true);
        Require(data.Length > 55);
        int len = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(53));
        Require(len is > 0 and <= 1023 && data.Length > 55 + len);
        var r = new CborReader(data.AsMemory(55 + len), CborConformanceMode.Strict, true);
        Require(r.ReadStartMap() == 5);
        byte[] x = [], y = [];
        for (int i = 0; i < 5; i++)
            switch (r.ReadInt32())
            {
                case 1: Require(r.ReadInt32() == 2); break;
                case 3: Require(r.ReadInt32() == -7); break;
                case -1: Require(r.ReadInt32() == 1); break;
                case -2: x = r.ReadByteString(); break;
                case -3: y = r.ReadByteString(); break;
                default: throw new CryptographicException();
            }
        r.ReadEndMap();
        Require(x.Length == 32 && y.Length == 32);
        return new(data[55..(55 + len)], x, y, count);
    }
    public static Key Verify(Key key, string challenge, Proof proof)
    {
        Require(proof.Id.SequenceEqual(key.Id));
        var next = Flags(proof.Data, false);
        Require(next > key.Counter || (next == 0 && key.Counter == 0));
        using var ec = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new() { X = key.X, Y = key.Y } });
        Require(ec.VerifyData((byte[])[.. proof.Data, .. SHA256.HashData(Client(challenge))], proof.Signature,
             HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return key with { Counter = next };
    }

    // Windows SDK webauthn.h. Cancellation is supported by MakeCredential v2 and GetAssertion v3.
    [StructLayout(LayoutKind.Sequential)] struct Entity { public int Version; public nint Id, Name, Icon; }
    [StructLayout(LayoutKind.Sequential)] struct Blob { public int Size; public nint Data; }
    [StructLayout(LayoutKind.Sequential)] struct User { public int Version, Size; public nint Data, Name, Icon, Display; }
    [StructLayout(LayoutKind.Sequential)] struct Credential { public int Version, Size; public nint Data, Type; }
    [StructLayout(LayoutKind.Sequential)] struct Algorithm { public int Version; public nint Type; public int Alg; }
    [StructLayout(LayoutKind.Sequential)] struct MakeOptions
    {
        public int Version, Timeout; public Blob List, Extensions;
        public int Attachment, RequireResidentKey, UserVerification, Conveyance, Flags;
        public nint CancellationId;
    }
    [StructLayout(LayoutKind.Sequential)] struct GetOptions
    {
        public int Version, Timeout; public Blob List, Extensions;
        public int Attachment, UserVerification, Flags;
        public nint U2fAppId, UsedU2fAppId, CancellationId;
    }
    [DllImport(Dll, ExactSpelling = true)] static extern int WebAuthNGetCancellationId(out Guid cancellationId);
    [DllImport(Dll, ExactSpelling = true)] static extern int WebAuthNCancelCurrentOperation(in Guid cancellationId);
    [StructLayout(LayoutKind.Sequential)] struct Attestation { public int Version; public nint Format; public Blob Auth, Statement; public int DecodeType; public nint Decoded; public Blob Object, Id, Ext; public int Transport; }
    [StructLayout(LayoutKind.Sequential)] struct Assertion { public int Version, Size; public nint Auth; public Blob Sig; public Credential Id; }
    [DllImport(Dll)] static extern int WebAuthNAuthenticatorMakeCredential(nint window, in Entity rp, in User user, in Blob alg, in Credential client, in MakeOptions options, out nint result);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)] static extern int WebAuthNAuthenticatorGetAssertion(nint window, string rp, in Credential client, in GetOptions options, out nint result);
    [DllImport(Dll)] static extern void WebAuthNFreeCredentialAttestation(nint att);
    [DllImport(Dll)] static extern void WebAuthNFreeAssertion(nint assertion);
    class Memory : IDisposable
    {
        readonly List<nint> used = [];
        public nint Hold(nint p) { used.Add(p); return p; }
        public nint String(string text) => Hold(Marshal.StringToHGlobalUni(text));
        public nint Bytes(byte[] bytes) { var p = Hold(Marshal.AllocHGlobal(bytes.Length)); Marshal.Copy(bytes, 0, p, bytes.Length); return p; }
        public nint ArrayOf<T>(T[] values) where T : struct
        {
            int len = Marshal.SizeOf<T>(); var p = Hold(Marshal.AllocHGlobal(len * values.Length));
            for (int i = 0; i < values.Length; i++) Marshal.StructureToPtr(values[i], p + i * len, false);
            return p;
        }
        public void Dispose() { foreach (var p in used) Marshal.FreeHGlobal(p); }
    }
    static byte[] Copy(nint p, int length)
    {
        Require(p != 0 && length is > 0 and <= 16384);
        byte[] b = new byte[length]; Marshal.Copy(p, b, 0, length); return b;
    }
    public static Proof Prompt(nint hwnd, string challenge, byte[][] ids, bool create, bool platform = false, CancellationToken token = default)
    {
        using Memory mem = new();
        var json = Client(challenge, create);
        var client = new Credential { Version = 1, Size = json.Length, Data = mem.Bytes(json), Type = mem.String("SHA-256") };
        var type = mem.String("public-key");
        token.ThrowIfCancellationRequested();
        Marshal.ThrowExceptionForHR(WebAuthNGetCancellationId(out var requestId));
        var pointer = mem.Bytes(requestId.ToByteArray());
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(90));
        using var registration = timeout.Token.Register(() => WebAuthNCancelCurrentOperation(in requestId));
        void Check(int status)
        {
            token.ThrowIfCancellationRequested();
            if (timeout.IsCancellationRequested) throw new TimeoutException();
            Marshal.ThrowExceptionForHR(status);
        }
        Blob list = default;
        if (ids.Length > 0) list = new() { Size = ids.Length, Data = mem.ArrayOf(ids.Select(id => new Credential { Version = 1, Size = id.Length, Data = mem.Bytes(id), Type = type }).ToArray()) };
        timeout.Token.ThrowIfCancellationRequested();
        if (create)
        {
            MakeOptions options = new() { Version = 2, Timeout = 90000, Attachment = platform ? 1 : 2,
                UserVerification = 1, Conveyance = 1, List = list, CancellationId = pointer };
            Entity rp = new() { Version = 1, Id = mem.String(Rp), Name = mem.String("USB Sentinel") };
            User user = new() { Version = 1, Size = 32, Data = mem.Bytes(RandomNumberGenerator.GetBytes(32)), Name = mem.String("Administrator"), Display = rp.Name };
            Blob alg = new() { Size = 1, Data = mem.ArrayOf<Algorithm>([new() { Version = 1, Type = type, Alg = -7 }]) };
            int status = WebAuthNAuthenticatorMakeCredential(hwnd, rp, user, alg, client, options, out var ptr);
            try
            {
                Check(status);
                var att = Marshal.PtrToStructure<Attestation>(ptr);
                Require(platform ? att.Version >= 3 && (att.Transport == 0 || att.Transport == 16) : att.Version >= 3 && att.Transport == 1);
                return new(Copy(att.Id.Data, att.Id.Size), Copy(att.Auth.Data, att.Auth.Size), []);
            }
            finally { if (ptr != 0) WebAuthNFreeCredentialAttestation(ptr); }
        }
        GetOptions get = new() { Version = 3, Timeout = 90000, Attachment = platform ? 1 : 2,
            UserVerification = 1, List = list, CancellationId = pointer };
        int resultCode = WebAuthNAuthenticatorGetAssertion(hwnd, Rp, client, get, out var a);
        try
        {
            Check(resultCode);
            var result = Marshal.PtrToStructure<Assertion>(a);
            return new(Copy(result.Id.Data, result.Id.Size), Copy(result.Auth, result.Size), Copy(result.Sig.Data, result.Sig.Size));
        }
        finally { if (a != 0) WebAuthNFreeAssertion(a); }
    }
}
