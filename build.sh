#!/bin/bash
# Build the Rust FFI archive and vendor it for the C# static-link trio.
# Produces native/libpkarr_ffi.<os>-<arch>.a (e.g. libpkarr_ffi.osx-arm64.a).
set -e

cargo build --release

HOST=$(rustc -vV | sed -n 's/^host: //p')
case "$HOST" in
  aarch64-apple-darwin)     RID="osx-arm64" ;;
  aarch64-unknown-linux-gnu) RID="linux-arm64" ;;
  x86_64-unknown-linux-gnu)  RID="linux-x64" ;;
  *) echo "unsupported rust host: $HOST" >&2; exit 1 ;;
esac

mkdir -p native
cp "target/release/libpkarr_ffi.a" "native/libpkarr_ffi.$RID.a"
echo "vendored native/libpkarr_ffi.$RID.a"