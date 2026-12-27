# PkarrSharp

C# bindings over the Rust `pkarr-ffi` crate ([pkarr 9.0.0](https://crates.io/crates/pkarr)):
publish and resolve public-key-addressable DNS records over Mainline DHT, plus
managed codec pieces (DNS packet encoder/decoder, z-base-32, Ed25519 signed
packets) and a relay DoH client. As of 0.1.0 the native archive is **statically
linked into a Native AOT executable** — no dylib shipping, no `DllImport`,
source-generated `LibraryImport` marshalling.

## What changed in 0.1.0

- **pkarr 3.7.1 → 9.0.0**: `resolve`/`resolve_most_recent` collapsed into
  `resolve(key, ResolvePolicy)` (`CacheFirst` / `NetworkOnly`), `publish`
  takes one argument and returns the `StoredNodeCount` acknowledgements, and
  the packet builder wants typed `Name` + `TXT` pieces instead of raw strings.
- **Static linking**: `crate-type = ["cdylib", "staticlib", "rlib"]`; the C#
  trio (`DirectPInvoke` + `NativeLibrary` + `LinkerArg`) links
  `native/libpkarr_ffi.<rid>.a` at AOT publish time. `build.sh` vendors it.
- **Ownership fixed**: the old surface leaked every `pkarr_generate_keypair` /
  `pkarr_publish` payload (no free function existed) and could panic across
  the FFI boundary on interior NULs. Added `pkarr_free_buffer` /
  `pkarr_free_string`, NUL-safe `CString` creation, and capacity-exact
  `std::alloc` layouts so `pkarr_free_*` can never mismatch a `Vec` capacity.
- **`RData` types fixed**: HTTPS/SVCB now report 65/64 (were both 0).
- net8.0 → net11.0, NSec.Cryptography 25.4.0 → 26.4.0.

## Layout

| Path | Role |
|---|---|
| `src/lib.rs` | Rust FFI: 9 `#[no_mangle]` exports + `ResolveResult`/`SignedPacketFFI` ABI |
| `PkarrSharp/Native.cs` | Source-generated `[LibraryImport]` bindings + struct layouts + free ledger |
| `PkarrSharp/PkarrClient.cs` | Friendly facade: `Pkarr.Init/Shutdown/GenerateKeyPair/Resolve/Publish` |
| `PkarrSharp/PkarrSignedPacket.cs` | Managed signed-packet codec (Ed25519 via NSec) |
| `PkarrSharp/DnsDecoder.cs`, `DnsPacketEncoder.cs` | Managed DNS packet encode/decode |
| `PkarrSharp/ZBase32EncoderDecoder.cs` | z-base-32 (RFC 4648 base32, reversed alphabet) |
| `PkarrSharp/PkarrRelayClient.cs` | Relay DoH resolution (managed, no native) |
| `tests/` | **Native AOT console suite** (coverage matrix + ownership ledger) |
| `PkarrSharp.Tests/` | Managed codec / relay tests (`dotnet test`) |
| `native/` | Vendored fat static archive per RID |

## NuGet

`PkarrSharp` ships with the osx-arm64 static archive and a `buildTransitive`
targets file, so an AOT consumer gets static linking for free — just
`PackageReference` it and set `<PublishAot>true</PublishAot>` + a RID. On
platforms without a vendored archive (linux/windows) the targets stay silent;
build the archive yourself (`./build.sh`), drop
`native/libpkarr_ffi.<rid>.a` in, and restore again.

## Native build

    ./build.sh        # cargo build --release + vendor native/libpkarr_ffi.<rid>.a

## The C# trio (tests/PkarrTests.csproj)

    <DirectPInvoke Include="pkarr_ffi" />
    <NativeLibrary Include="../native/libpkarr_ffi.osx-arm64.a" />
    <LinkerArg Include="-lm" /> <LinkerArg Include="-lpthread" /> <LinkerArg Include="-ldl" />

## Usage

```csharp
using PkarrSharp;

Pkarr.Init();                                        // idempotent; global tokio runtime
PkarrKeyPair kp = Pkarr.GenerateKeyPair();            // z32 public + hex secret
string ack = Pkarr.Publish(kp.SecretKeyHex, "_probe", "hello", ttl: 60);
PkarrSignedPacketInfo p = Pkarr.Resolve(kp.PublicKeyZBase32, mostRecent: true);
foreach (var r in p.Records) Console.WriteLine($"{r.RdataType} {r.Name} = {r.Rdata}");
Pkarr.Shutdown();

// managed codec (offline):
byte[] signed = PkarrSignedPacket.CreateSignedTxtRecord(pubZ32, rawSeed, "_probe", "hi");
bool ok = PkarrSignedPacket.ParseRelayResponse(signed, pubBytes).SignatureValidated;
```

## Ownership rules

- `ResolveResult.error` and `pkarr_init`'s return: malloc'd C string →
  `pkarr_free_string` (or `pkarr_free_result` for the whole struct).
- `pkarr_generate_keypair` / `pkarr_publish` `data`: plain byte buffer →
  `pkarr_free_buffer`.
- `pkarr_resolve` `data`: boxed `SignedPacketFFI` → `pkarr_free_signed_packet_ffi`
  (frees the nested record strings and raw bytes too — copy packet-owned bytes
  with `Marshal.Copy`, never a second free).
- Static/const strings never cross this boundary; everything malloc'd is owned
  by exactly one free call (ledger in `Native`).

## Run

    dotnet publish tests/PkarrTests.csproj -c Release
    ./tests/bin/Release/net11.0/osx-arm64/publish/PkarrTests
    dotnet test PkarrSharp.Tests/PkarrSharp.Tests.csproj   # managed suites

The console runner prints per-check results, a worst-status coverage matrix
over all 9 exports, and the ownership ledger. Network-dependent checks
(DHT publish/resolve) SKIP — never FAIL — when the environment blocks them;
everything crypto/deterministic must PASS.