using System.Runtime.InteropServices;
using System.Text;

namespace PkarrSharp;

/// <summary>Raised when a native pkarr call fails; message is the native error string.</summary>
public sealed class PkarrException : Exception
{
    public PkarrException(string message) : base(message) { }
}

/// <summary>An ed25519 keypair as returned by pkarr_generate_keypair.</summary>
public readonly record struct PkarrKeyPair(string PublicKeyZBase32, string SecretKeyHex);

/// <summary>One DNS resource record inside a resolved signed packet.</summary>
public readonly record struct PkarrRecord(
    string Name, ushort ClassType, uint Ttl, ushort RdataType, string Rdata);

/// <summary>A resolved pkarr signed packet, fully owned by managed code.</summary>
public sealed record PkarrSignedPacketInfo(
    string PublicKey,
    ulong Timestamp,
    ulong LastSeen,
    IReadOnlyList<PkarrRecord> Records,
    byte[] RawData);

/// <summary>
/// Friendly facade over the pkarr-ffi surface. The Rust side keeps a
/// process-global tokio runtime + client singleton, so Init is idempotent and
/// Shutdown tears it down; every failed call throws PkarrException with the
/// native error string. All native buffers are freed here (ledger in Native).
/// </summary>
public static class Pkarr
{
    private static bool _initialized;

    public static bool Initialized => _initialized;

    public static void Init()
    {
        if (_initialized) return;
        IntPtr err = Native.pkarr_init();
        if (err != IntPtr.Zero)
        {
            string message = Marshal.PtrToStringUTF8(err) ?? "unknown init error";
            Native.pkarr_free_string(err);
            throw new PkarrException(message);
        }
        _initialized = true;
    }

    public static void Shutdown()
    {
        if (!_initialized) return;
        _initialized = false;
        Native.pkarr_shutdown();
    }

    /// <summary>Fresh ed25519 keypair: z-base-32 public key + hex secret key.</summary>
    public static PkarrKeyPair GenerateKeyPair()
    {
        Init();
        Native.ResolveResultFFI r = Native.pkarr_generate_keypair();
        if (r.Error != IntPtr.Zero)
        {
            string message = Native.TakeString(r.Error);
            throw new PkarrException(message);
        }
        string combined = Encoding.UTF8.GetString(Native.TakeBuffer(r.Data, r.Length));
        int sep = combined.IndexOf('|');
        if (sep < 0) throw new PkarrException("malformed keypair payload");
        return new PkarrKeyPair(combined[..sep], combined[(sep + 1)..]);
    }

    /// <summary>
    /// Resolves a signed packet for a z-base-32 public key. mostRecent=true
    /// bypasses the local cache and asks the DHT for the newest value
    /// (pkarr 9 ResolvePolicy::NetworkOnly).
    /// </summary>
    public static PkarrSignedPacketInfo Resolve(string publicKeyZBase32, bool mostRecent = false)
    {
        Init();
        Native.ResolveResultFFI r = Native.pkarr_resolve(publicKeyZBase32, mostRecent ? (byte)1 : (byte)0);
        if (r.Error != IntPtr.Zero)
        {
            string message = Native.TakeString(r.Error);
            throw new PkarrException(message);
        }

        Native.SignedPacketFFI packet = Marshal.PtrToStructure<Native.SignedPacketFFI>(r.Data);
        string publicKey = Marshal.PtrToStringUTF8(packet.PublicKey) ?? string.Empty;

        var records = new List<PkarrRecord>();
        IntPtr recordsPtr = packet.Records;
        for (nint i = 0; i < packet.RecordsCount; i++)
        {
            IntPtr recPtr = IntPtr.Add(recordsPtr, (int)(i * Marshal.SizeOf<Native.ResourceRecordFFI>()));
            Native.ResourceRecordFFI rec = Marshal.PtrToStructure<Native.ResourceRecordFFI>(recPtr);
            records.Add(new PkarrRecord(
                Marshal.PtrToStringUTF8(rec.Name) ?? string.Empty,
                rec.ClassType,
                rec.Ttl,
                rec.RdataType,
                Marshal.PtrToStringUTF8(rec.RdataData) ?? string.Empty));
        }

        // raw bytes belong to the packet struct: copy WITHOUT freeing here,
        // pkarr_free_signed_packet_ffi below releases them (double-free abort).
        byte[] raw = new byte[packet.RawLength];
        if (packet.RawLength > 0)
            Marshal.Copy(packet.RawData, raw, 0, (int)packet.RawLength);
        Native.pkarr_free_signed_packet_ffi(packet);
        Native.PacketsFreed++;

        return new PkarrSignedPacketInfo(publicKey, packet.Timestamp, packet.LastSeen, records, raw);
    }

    /// <summary>
    /// Publishes a TXT record (recordName = DNS name, txtValue = text) signed
    /// with the hex ed25519 secret key; returns the native success message.
    /// </summary>
    public static string Publish(string secretKeyHex, string recordName, string txtValue, uint ttl = 60)
    {
        Init();
        Native.ResolveResultFFI r = Native.pkarr_publish(secretKeyHex, recordName, txtValue, ttl);
        if (r.Error != IntPtr.Zero)
        {
            string message = Native.TakeString(r.Error);
            throw new PkarrException(message);
        }
        return Encoding.UTF8.GetString(Native.TakeBuffer(r.Data, r.Length));
    }
}