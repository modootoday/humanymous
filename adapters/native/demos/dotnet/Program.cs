// Minimal Tier 2A .NET 8 P/Invoke Demo Surface for humanymous_native_abi_v1.
// Safe managed consumer only: zero duplicated scoring or policy logic.
using System.Runtime.InteropServices;
using System.Text;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: HumanymousNativeDemo <path-to-humanymous-native-abi-export-lib>");
    return 2;
}

if (Marshal.SizeOf<HmnCommand>() != 88 || Marshal.SizeOf<HmnResponse>() != 48)
{
    Console.Error.WriteLine($"layout mismatch: Command={Marshal.SizeOf<HmnCommand>()} Response={Marshal.SizeOf<HmnResponse>()}");
    return 3;
}

nint lib = NativeLibrary.Load(args[0]);
try
{
    nint sym = NativeLibrary.GetExport(lib, "humanymous_native_abi_v1");
    var abi = Marshal.GetDelegateForFunctionPointer<AbiCall>(sym);

    // 1. Negative: non-zero flags must fail closed (status=2)
    var badFlags = MakeCmd(1, 0, 0);
    badFlags.Flags = 1;
    var rBad = abi(badFlags);
    if (rBad.Reply.Status != 2 || rBad.Reply.Value != 0)
    {
        Console.Error.WriteLine($"bad flags check failed: status={rBad.Reply.Status}");
        return 4;
    }

    // 2. Open + GC pressure loop validating valid + A11y + tampered envelopes
    var rOpen = abi(MakeCmd(1, 0, 0));
    if (rOpen.Reply.Status != 0 || rOpen.Reply.Value == 0)
    {
        Console.Error.WriteLine($"open failed: status={rOpen.Reply.Status}");
        return 5;
    }
    ulong ctx = rOpen.Reply.Value;

    for (int i = 0; i < 4; i++)
    {
        GC.Collect();
        var valid = RunEnvelope(abi, ctx,
            $"v=1\nsurface=game_engine\napp_id=demo.dotnet.unity\nnonce=nonce_dn_0000000{i}\nattest_kind=none\naccessibility_active=0\nsensor_samples=24\n");
        if (valid.Reply.Status != 0 || ((valid.Reply.Value >> 8) & 0xff) != 4)
        {
            Console.Error.WriteLine($"valid game_engine failed: status={valid.Reply.Status}");
            return 6;
        }
    }

    var a11y = RunEnvelope(abi, ctx,
        "v=1\nsurface=desktop\napp_id=demo.dotnet.app\nnonce=nonce_dn_a11y0001\nattest_kind=none\naccessibility_active=1\nsensor_samples=0\n");
    if (a11y.Reply.Status != 0 || ((a11y.Reply.Value >> 16) & 1) != 1)
    {
        Console.Error.WriteLine($"a11y check failed: status={a11y.Reply.Status}");
        return 7;
    }

    var tampered = RunEnvelope(abi, ctx,
        "v=1\nsurface=mobile\napp_id=demo.dotnet.app\nnonce=nonce_dn_bad00001\nattest_kind=play_integrity\n");
    if (tampered.Reply.Status != 2 || tampered.Reply.Value != 0)
    {
        Console.Error.WriteLine($"missing attest_token rejection failed: status={tampered.Reply.Status}");
        return 8;
    }

    var rClose = abi(MakeCmd(2, ctx, 0));
    var rStale = abi(MakeCmd(3, ctx, 0));
    if (rClose.Reply.Status != 0 || rStale.Reply.Status != 3)
    {
        Console.Error.WriteLine($"close/use-after-close failed: close={rClose.Reply.Status} stale={rStale.Reply.Status}");
        return 9;
    }

    Console.WriteLine("{\"surface\":\"dotnet\",\"status\":\"passed\",\"cases\":6,\"a11y_preserved\":true}");
    return 0;
}
finally
{
    NativeLibrary.Free(lib);
}

static HmnCommand MakeCmd(uint op, ulong ctx, ulong buf) => new()
{
    Version = new HmnVersion { Major = 1, Minor = 0, StructSize = 16, Reserved = 0 },
    Operation = op,
    Flags = 0,
    Context = ctx,
    Buffer = buf,
    Offset = 0,
    Length = 0,
    Data = new byte[32]
};

static HmnResponse RunEnvelope(AbiCall abi, ulong ctx, string payload)
{
    byte[] bytes = Encoding.UTF8.GetBytes(payload);
    var alloc = MakeCmd(3, ctx, 0);
    alloc.Length = (ulong)bytes.Length;
    var rAlloc = abi(alloc);
    if (rAlloc.Reply.Status != 0) return rAlloc;
    ulong buf = rAlloc.Reply.Value;
    try
    {
        int off = 0;
        while (off < bytes.Length)
        {
            int chunk = Math.Min(32, bytes.Length - off);
            var w = MakeCmd(6, ctx, buf);
            w.Offset = (ulong)off;
            w.Length = (ulong)chunk;
            Array.Copy(bytes, off, w.Data, 0, chunk);
            var rw = abi(w);
            if (rw.Reply.Status != 0) return rw;
            off += chunk;
        }
        return abi(MakeCmd(8, ctx, buf));
    }
    finally
    {
        abi(MakeCmd(4, ctx, buf));
    }
}

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
delegate HmnResponse AbiCall(HmnCommand command);

[StructLayout(LayoutKind.Sequential)]
struct HmnVersion
{
    public uint Major;
    public uint Minor;
    public uint StructSize;
    public uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
struct HmnCommand
{
    public HmnVersion Version;
    public uint Operation;
    public uint Flags;
    public ulong Context;
    public ulong Buffer;
    public ulong Offset;
    public ulong Length;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
    public byte[] Data;
}

[StructLayout(LayoutKind.Sequential)]
struct HmnReply
{
    public uint Status;
    public uint Reserved;
    public ulong Value;
}

[StructLayout(LayoutKind.Sequential)]
struct HmnResponse
{
    public HmnReply Reply;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
    public byte[] Data;
}
