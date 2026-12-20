#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PROFILE_FLAG=""
PROFILE_DIR="debug"
ABIS_CSV="${ANDROID_ABIS:-arm64-v8a}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      PROFILE_FLAG="--release"
      PROFILE_DIR="release"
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
mkdir -p "$SCRIPT_DIR/app/src/main/jniLibs" "$SCRIPT_DIR/app/src/main/java"

cargo ndk "${NDK_ARGS[@]}" -o "$SCRIPT_DIR/app/src/main/jniLibs" build -p vault-mobile-ffi --lib $PROFILE_FLAG

FIRST_ABI="$(echo "${ABI_LIST[0]}" | xargs)"
cargo run -p vault-mobile-ffi --bin uniffi-bindgen -- generate \
  --library "$SCRIPT_DIR/app/src/main/jniLibs/$FIRST_ABI/libvault_mobile_ffi.so" \
  --language kotlin \
  --out-dir "$SCRIPT_DIR/app/src/main/java" \
  --no-format

echo "Built $PROFILE_DIR [$ABIS_CSV] libvault_mobile_ffi.so and regenerated Kotlin bindings."
