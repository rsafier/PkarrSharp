using System.Runtime.InteropServices;

namespace PkarrSharp;

/// <summary>
/// Source-generated P/Invoke layer over the pkarr-ffi static archive
/// (native/libpkarr_ffi.&lt;rid&gt;.a). Ownership contract (src/lib.rs):
///   - ResolveResult.error / pkarr_init return: malloc'd C strings, free with
///     pkarr_free_string / pkarr_free_result.
///   - ResolveResult.data: pkarr_resolve returns a boxed SignedPacketFFI free
///     with pkarr_free_signed_packet_ffi; pkarr_generate_keypair /
///     pkarr_publish return plain byte buffers free with pkarr_free_buffer.
/// </summary>
public static partial class Native
{
    private const string Lib = "pkarr_ffi";

    // --- ledger (exercises proof for the runner) ---
    public static int StringsFreed;
    public static int BuffersFreed;
    public static int PacketsFreed;

    [StructLayout(LayoutKind.Sequential)]
    public struct ResolveResultFFI
    {
        public IntPtr Data;
        public nint Length;
        public IntPtr Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ResourceRecordFFI
    {
        public IntPtr Name;
        public ushort ClassType;
        public uint Ttl;
        public ushort RdataType;
        public IntPtr RdataData;
        public nint RdataLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignedPacketFFI
    {
        public IntPtr PublicKey;
        public ulong Timestamp;
        public ulong LastSeen;
        public IntPtr Records;
        public nint RecordsCount;
        public IntPtr RawData;
        public nint RawLength;
    }

    // --- exports (Rust bool is 1 byte; pass as byte) ---

    [LibraryImport(Lib)]
    public static partial IntPtr pkarr_init();

    [LibraryImport(Lib)]
    public static partial void pkarr_shutdown();

    [LibraryImport(Lib)]
    public static partial ResolveResultFFI pkarr_resolve(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string publicKeyStr,
        byte mostRecent);

    [LibraryImport(Lib)]
    public static partial ResolveResultFFI pkarr_generate_keypair();

    [LibraryImport(Lib)]
    public static partial ResolveResultFFI pkarr_publish(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string privateKeyStr,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string txtKey,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string txtValue,
        uint ttl);

    [LibraryImport(Lib)]
    public static partial void pkarr_free_result(ResolveResultFFI result);

    [LibraryImport(Lib)]
    public static partial void pkarr_free_signed_packet_ffi(SignedPacketFFI packet);

    [LibraryImport(Lib)]
    public static partial void pkarr_free_buffer(IntPtr data, nint length);

    [LibraryImport(Lib)]
    public static partial void pkarr_free_string(IntPtr s);

    // --- ownership helpers ---

    /// <summary>Copies and frees a malloc'd C string.</summary>
    public static string TakeString(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return string.Empty;
        string s = Marshal.PtrToStringUTF8(ptr) ?? string.Empty;
        pkarr_free_string(ptr);
        StringsFreed++;
        return s;
    }

    /// <summary>Copies and frees a malloc'd byte buffer.</summary>
    public static byte[] TakeBuffer(IntPtr ptr, nint length)
    {
        if (ptr == IntPtr.Zero || length <= 0) return [];
        byte[] data = new byte[length];
        Marshal.Copy(ptr, data, 0, (int)length);
        pkarr_free_buffer(ptr, length);
        BuffersFreed++;
        return data;
    }
}