#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PROFILE_FLAG=""
PROFILE_DIR="debug"

if [[ "${1:-}" == "--release" ]]; then
  PROFILE_FLAG="--release"
  PROFILE_DIR="release"
fi

cd "$ROOT_DIR"
mkdir -p "$SCRIPT_DIR/app/src/main/jniLibs" "$SCRIPT_DIR/app/src/main/java"

cargo ndk -t arm64-v8a -o "$SCRIPT_DIR/app/src/main/jniLibs" build -p vault-mobile-ffi --lib $PROFILE_FLAG
cargo run -p vault-mobile-ffi --bin uniffi-bindgen -- generate \
  --library "$SCRIPT_DIR/app/src/main/jniLibs/arm64-v8a/libvault_mobile_ffi.so" \
  --language kotlin \
  --out-dir "$SCRIPT_DIR/app/src/main/java" \
  --no-format

echo "Built $PROFILE_DIR arm64-v8a libvault_mobile_ffi.so and regenerated Kotlin bindings."
