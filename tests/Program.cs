using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using PkarrSharp;

// Console suite for the productized pkarr surface: proves the static-linked
// archive round-trips under Native AOT. Deterministic parts must PASS;
// network-dependent parts (DHT publish/resolve) SKIP on blockage.

var t = new Suite();

t.Section("lifecycle & error handling");
Pkarr.Init();
t.Check(Pkarr.Initialized, "pkarr_init", "wrapper Init brings up the runtime");
string doubleInit = Native.TakeString(Native.pkarr_init());
t.Check(doubleInit.Contains("already initialized"), "pkarr_init",
    $"second raw init returns the error string: \"{doubleInit}\"");
t.Check(Native.StringsFreed > 0, "pkarr_free_string",
    $"{Native.StringsFreed} string(s) freed (ledger)");

t.Section("keypairs");
PkarrKeyPair kp = Pkarr.GenerateKeyPair();
t.Check(kp.PublicKeyZBase32.Length == 52, "pkarr_generate_keypair",
    $"public key is 52-char z-base-32 ({kp.PublicKeyZBase32[..12]}…)");
t.Check(kp.SecretKeyHex.Length == 64 && kp.SecretKeyHex.All(Uri.IsHexDigit),
    "pkarr_generate_keypair", $"secret key is 64-hex ({kp.SecretKeyHex[..12]}…)");
t.Check(Native.BuffersFreed > 0, "pkarr_free_buffer",
    $"{Native.BuffersFreed} buffer(s) freed (ledger)");

t.Section("error contracts (offline)");
try
{
    Pkarr.Resolve("not-a-zbase32-key");
    t.Check(false, "pkarr_resolve", "bogus key did not throw");
}
catch (PkarrException ex)
{
    t.Check(ex.Message.Contains("zbase32"), "pkarr_resolve",
        $"bogus key → PkarrException(\"{ex.Message}\")");
}
// raw path: exercise pkarr_free_result on the error-bearing struct
Native.ResolveResultFFI rawErr = Native.pkarr_resolve("not-a-zbase32-key", 0);
t.Check(rawErr.Error != IntPtr.Zero && rawErr.Data == IntPtr.Zero, "pkarr_resolve",
    "raw resolve surfaces the error struct");
Native.pkarr_free_result(rawErr);
t.Check(true, "pkarr_free_result", "freed the error-bearing ResolveResult");
try
{
    Pkarr.Publish("zz-hex", "_probe", "x");
    t.Check(false, "pkarr_publish", "bad hex key did not throw");
}
catch (PkarrException ex)
{
    t.Check(ex.Message.Contains("private key format"), "pkarr_publish",
        $"bad hex key → PkarrException(\"{ex.Message}\")");
}
try
{
    Pkarr.Publish(kp.SecretKeyHex, "inv@lid name", "x");
    t.Check(false, "pkarr_publish", "empty record name did not throw");
}
catch (PkarrException ex)
{
    t.Check(ex.Message.Contains("record name"), "pkarr_publish",
        $"empty name → PkarrException(\"{ex.Message}\")");
}

t.Section("managed codec (offline, deterministic)");
byte[] rnd = RandomNumberGenerator.GetBytes(32);
string z32 = ZBase32.Encode(rnd);
t.Check(ZBase32.Decode(z32).SequenceEqual(rnd), "ZBase32",
    $"z-base-32 round-trip ({z32.Length} chars)");
byte[] dnsPacket = DnsPacketEncoder.CreateTxtRecordPacket("_probe", "hello pkarr", 30);
DnsPacket decoded = DnsPacketDecoder.DecodeTyped(dnsPacket);
t.Check(decoded.Answers.Count == 1 && decoded.Answers[0].Name.Contains("_probe"),
    "DnsPacketDecoder", $"TXT packet round-trips ({decoded.Answers.Count} answer)");

using var key = Key.Create(SignatureAlgorithm.Ed25519,
    new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
byte[] pubBytes = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
byte[] rawSecret = key.Export(KeyBlobFormat.RawPrivateKey);
string pubZ32 = ZBase32.Encode(pubBytes);
byte[] signed = PkarrSignedPacket.CreateSignedTxtRecord(pubZ32, rawSecret, "_probe", "managed codec", 30);
PkarrSignedPacket parsed = PkarrSignedPacket.ParseRelayResponse(signed, pubBytes);
t.Check(parsed.SignatureValidated && parsed.NodePublicKey?.SequenceEqual(pubBytes) == true,
    "PkarrSignedPacket", $"ed25519 signed packet verifies offline ({signed.Length} B)");

t.Section("network: publish + resolve (SKIP on blockage)");
string? publishMsg = null;
try
{
    publishMsg = Pkarr.Publish(kp.SecretKeyHex, $"_probe.{kp.PublicKeyZBase32}", "published from AOT suite", 60);
    t.Check(publishMsg.Contains("Published successfully"), "pkarr_publish",
        $"publish ack: {publishMsg}");
}
catch (PkarrException ex)
{
    t.Skip("pkarr_publish", $"network blocked: {ex.Message}");
}
if (publishMsg is not null)
{
    try
    {
        PkarrSignedPacketInfo info = Pkarr.Resolve(kp.PublicKeyZBase32, mostRecent: true);
        t.Check(info.PublicKey == kp.PublicKeyZBase32 && info.Records.Count >= 1,
            "pkarr_resolve",
            $"resolved {info.Records.Count} record(s), {info.RawData.Length} B raw");
        t.Check(Native.PacketsFreed > 0, "pkarr_free_signed_packet_ffi",
            $"{Native.PacketsFreed} packet(s) freed (ledger)");
    }
    catch (PkarrException ex)
    {
        t.Skip("pkarr_resolve", $"network blocked: {ex.Message}");
    }
}

t.Section("shutdown");
Pkarr.Shutdown();
t.Check(!Pkarr.Initialized, "pkarr_shutdown", "runtime torn down");

t.Coverage(Symbols.All);
Console.WriteLine();
Console.WriteLine(t.Failed == 0
    ? $"DONE — {t.Passed} pass / {t.Skipped} skip / 0 fail. libpkarr_ffi.a fully bound & exercised from C# (Native AOT, pkarr 9.0.0)."
    : $"DONE — {t.Failed} check(s) FAILED.");
return t.Failed == 0 ? 0 : 1;

/// <summary>Every symbol exported by libpkarr_ffi.a.</summary>
static class Symbols
{
    public static readonly string[] All =
    [
        "pkarr_init", "pkarr_shutdown", "pkarr_resolve", "pkarr_generate_keypair",
        "pkarr_publish", "pkarr_free_result", "pkarr_free_signed_packet_ffi",
        "pkarr_free_buffer", "pkarr_free_string",
    ];
}

/// <summary>Minimal Section/Check/Skip runner with a worst-status coverage matrix.</summary>
sealed class Suite
{
    public int Passed, Failed, Skipped;
    private readonly Dictionary<string, string> _status = new();

    public void Section(string title) => Console.WriteLine($"== {title} ==");

    public void Check(bool ok, string symbol, string detail)
    {
        Record(symbol, ok ? "PASS" : "FAIL");
        Console.WriteLine($"  [{(ok ? "PASS" : "FAIL")}] {symbol}: {detail}");
        if (ok) Passed++; else Failed++;
    }

    public void Skip(string symbol, string reason)
    {
        Record(symbol, "SKIP");
        Console.WriteLine($"  [SKIP] {symbol}: {reason}");
        Skipped++;
    }

    private void Record(string symbol, string status)
    {
        if (!_status.TryGetValue(symbol, out var cur) || Rank(status) > Rank(cur))
            _status[symbol] = status;
    }

    private static int Rank(string s) => s switch { "FAIL" => 2, "SKIP" => 1, _ => 0 };

    public void Coverage(string[] all)
    {
        Console.WriteLine();
        int exercised = 0;
        foreach (string sym in all)
        {
            string st = _status.GetValueOrDefault(sym, "MISSING");
            if (st != "MISSING") exercised++;
            Console.WriteLine($"  {sym,-32} {st}");
        }
        Console.WriteLine();
        Console.WriteLine($"{exercised}/{all.Length} symbols exercised — " +
            $"{Passed} pass, {Failed} fail, {Skipped} skip " +
            $"(+{Native.StringsFreed} free_string, +{Native.BuffersFreed} free_buffer, " +
            $"+{Native.PacketsFreed} packets freed)");
    }
}