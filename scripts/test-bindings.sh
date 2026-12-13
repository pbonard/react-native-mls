#!/usr/bin/env bash
# Builds the Rust library for this machine and generates Node (N-API)
# bindings into test/napi, so Jest can run the TypeScript API against it.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo build --manifest-path "$root/rust/Cargo.toml"
case "$(uname -s)" in
  Darwin) lib="$root/rust/target/debug/libreact_native_mls.dylib" ;;
  *) lib="$root/rust/target/debug/libreact_native_mls.so" ;;
esac
rm -rf "$root/test/napi"
# ubrn reads the crate's metadata from the current directory.
cd "$root/rust"
"$root/node_modules/.bin/ubrn" generate napi bindings \
  --library "$lib" --ts-dir "$root/test/napi" --lib-absolute
