#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PROFILE_ARGS=()
PROFILE_DIR="debug"
ABIS_CSV="${ANDROID_ABIS:-arm64-v8a}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE_ARGS=(--profile release-android)
      PROFILE_DIR="release-android"
      shift
      ;;
    --with-x86_64|--all-abis)
      ABIS_CSV="arm64-v8a,x86_64"
      shift
      ;;
    --abis)
      ABIS_CSV="${2:?missing value for --abis}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: $0 [--release] [--with-x86_64 | --all-abis | --abis arm64-v8a,x86_64]" >&2
      exit 1
      ;;
  esac
done

IFS=',' read -r -a ABI_LIST <<< "$ABIS_CSV"
if [[ "${#ABI_LIST[@]}" -eq 0 ]]; then
  echo "No Android ABIs specified." >&2
  exit 1
fi

NDK_ARGS=()
for abi in "${ABI_LIST[@]}"; do
  abi_trimmed="$(echo "$abi" | xargs)"
  if [[ -n "$abi_trimmed" ]]; then
    NDK_ARGS+=(-t "$abi_trimmed")
  fi
done

cd "$ROOT_DIR"
rm -rf "$SCRIPT_DIR/app/src/main/jniLibs"
mkdir -p "$SCRIPT_DIR/app/src/main/jniLibs" "$SCRIPT_DIR/app/src/main/java"

cargo ndk -P 26 "${NDK_ARGS[@]}" -o "$SCRIPT_DIR/app/src/main/jniLibs" build -p vault-mobile-ffi --lib "${PROFILE_ARGS[@]}"
find "$SCRIPT_DIR/app/src/main/jniLibs" -type f -name '*.so' ! -name 'libvault_mobile_ffi.so' -delete

FIRST_ABI="$(echo "${ABI_LIST[0]}" | xargs)"
cargo run -p vault-mobile-ffi --features bindgen-cli --bin uniffi-bindgen -- generate \
  --library "$SCRIPT_DIR/app/src/main/jniLibs/$FIRST_ABI/libvault_mobile_ffi.so" \
  --language kotlin \
  --out-dir "$SCRIPT_DIR/app/src/main/java" \
  --no-format

if [[ "$PROFILE_DIR" == "release-android" ]]; then
  NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
  LLVM_STRIP=""
  if [[ -n "$NDK_DIR" ]]; then
    LLVM_STRIP="$(find -L "$NDK_DIR/toolchains/llvm/prebuilt" -maxdepth 3 -type f -name llvm-strip 2>/dev/null | head -n1 || true)"
  fi
  if [[ -z "$LLVM_STRIP" ]]; then
    LLVM_STRIP="$(command -v llvm-strip || true)"
  fi
  if [[ -z "$LLVM_STRIP" ]]; then
    echo "Error: llvm-strip not found; cannot strip release Android libraries." >&2
    exit 1
  fi
  "$LLVM_STRIP" --strip-unneeded "$SCRIPT_DIR"/app/src/main/jniLibs/*/libvault_mobile_ffi.so
fi

echo "Built $PROFILE_DIR [$ABIS_CSV] libvault_mobile_ffi.so and regenerated Kotlin bindings."
