#!/usr/bin/env bash
# Build the vGuard-bypass Zygisk module for arm64-v8a and package it as a
# flashable Magisk/KernelSU module zip. No Android Studio / Gradle needed —
# just the NDK's bundled CMake.
#
# Usage:  ./build.sh
# Env:    ANDROID_NDK_HOME (or ANDROID_NDK_ROOT). If unset, tries common paths.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CPP="$HERE/src/main/cpp"
ABI="arm64-v8a"
API=29
BUILD="$HERE/build/$ABI"
STAGE="$HERE/build/stage"
DIST="$HERE/dist"

# --- locate NDK -----------------------------------------------------------
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
  for c in "$HOME/Library/Android/sdk/ndk/"* "$HOME/Android/Sdk/ndk/"*; do
    [ -d "$c" ] && NDK="$c"
  done
fi
[ -n "$NDK" ] && [ -d "$NDK" ] || { echo "ERROR: set ANDROID_NDK_HOME to your NDK dir"; exit 1; }
echo ">> NDK: $NDK"

# --- fetch And64InlineHook (hook engine, vendored, static) ----------------
A64="$CPP/And64InlineHook"
if [ ! -f "$A64/And64InlineHook.cpp" ]; then
  echo ">> fetching And64InlineHook"
  mkdir -p "$A64"
  base="https://raw.githubusercontent.com/rprop/And64InlineHook/master"
  curl -fsSL "$base/And64InlineHook.cpp" -o "$A64/And64InlineHook.cpp"
  curl -fsSL "$base/And64InlineHook.hpp" -o "$A64/And64InlineHook.hpp"
fi

# --- configure + build ----------------------------------------------------
echo ">> cmake configure"
cmake -S "$CPP" -B "$BUILD" \
  -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="$ABI" \
  -DANDROID_PLATFORM="android-$API" \
  -DCMAKE_BUILD_TYPE=Release \
  -GNinja >/dev/null

echo ">> cmake build"
cmake --build "$BUILD" >/dev/null

SO="$BUILD/libvguardbypass.so"
[ -f "$SO" ] || { echo "ERROR: build produced no .so"; exit 1; }
"$NDK"/toolchains/llvm/prebuilt/*/bin/llvm-strip --strip-all "$SO"
echo ">> built: $SO"

# --- package module zip ---------------------------------------------------
echo ">> packaging"
command rm -rf "$STAGE"
mkdir -p "$STAGE/zygisk"
cp "$HERE/module.prop" "$STAGE/module.prop"
cp -R "$HERE/template/." "$STAGE/"
cp "$SO" "$STAGE/zygisk/$ABI.so"

VER="$(sed -n 's/^version=//p' "$HERE/module.prop")"
mkdir -p "$DIST"
ZIP="$DIST/vguard_bypass-${VER}.zip"
command rm -f "$ZIP"
( cd "$STAGE" && zip -r -X "$ZIP" . >/dev/null )
echo ">> DONE: $ZIP"
echo "   install in KernelSU manager → reboot → launch LINE Pay"
