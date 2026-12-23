#!/usr/bin/env bash
# Build inti onering-rs untuk semua arsitektur Android & Linux.
#
#   ./build.sh                  # semua target yang toolchain-nya tersedia
#   ./build.sh android          # hanya .so (4 ABI)  -> dist/android/<abi>/libonering_rs.so
#   ./build.sh linux            # hanya server Linux    -> dist/linux/onering-server-linux-<arch>
#   ./build.sh host             # build native (debug cepat, tes unit)
#
# Prasyarat:
#   Android: rustup target add aarch64-linux-android armv7-linux-androideabi \
#                            x86_64-linux-android i686-linux-android
#            cargo install cargo-ndk   (butuh ANDROID_NDK_HOME)
#   Linux:   rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
#            apt-get install musl-tools
#            cross-arm64: https://musl.cc/aarch64-linux-musl-cross.tgz -> /opt
#                         (atau set CC_aarch64_unknown_linux_musl)
#
# Path toolchain TIDAK di-hardcode: linker cross dicari lewat env, PATH, /opt,
# lalu dilewati (dengan peringatan) bila tidak ada.
set -euo pipefail

cd "$(dirname "$0")"

MODE="${1:-all}"
DIST="$PWD/dist"
ANDROID_ABIS=(arm64-v8a armeabi-v7a x86_64 x86)
LINUX_ARCHES=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)

say()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!!  %s\033[0m\n' "$*" >&2; }

have_target() { rustup target list --installed 2>/dev/null | grep -qx "$1"; }
add_target()  { have_target "$1" || { say "rustup target add $1"; rustup target add "$1"; }; }

# Linker untuk target musl arm64: env > PATH > /opt (musl.cc).
musl_arm_tool() {
    local tool="$1" var
    var="CC_aarch64_unknown_linux_musl"
    [ -n "${!var:-}" ] && { dirname "${!var}"; return 0; }
    command -v "aarch64-linux-musl-$tool" >/dev/null && { command -v "aarch64-linux-musl-$tool" | xargs dirname; return 0; }
    for d in /opt/aarch64-linux-musl-cross/bin /usr/local/aarch64-linux-musl-cross/bin; do
        [ -x "$d/aarch64-linux-musl-$tool" ] && { echo "$d"; return 0; }
    done
    return 1
}

# NDK: env > $ANDROID_HOME/ndk/* (versi terbaru) > $ANDROID_SDK_ROOT/ndk/*.
find_ndk() {
    [ -n "${ANDROID_NDK_HOME:-}" ] && { echo "$ANDROID_NDK_HOME"; return 0; }
    local sdk
    for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" /opt/android-sdk "$HOME/Android/Sdk"; do
        [ -n "$sdk" ] && [ -d "$sdk/ndk" ] || continue
        ls -1d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1
        return 0
    done
    return 1
}

build_android() {
    local abi target
    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        ANDROID_NDK_HOME="$(find_ndk)" || true
        if [ -z "$ANDROID_NDK_HOME" ]; then
            warn "NDK tidak ditemukan — set ANDROID_NDK_HOME (mis. /opt/android-sdk/ndk/28.2.13676358)"
            return 1
        fi
        export ANDROID_NDK_HOME ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
        say "NDK: $ANDROID_NDK_HOME"
    fi
    for abi in "${ANDROID_ABIS[@]}"; do
        case "$abi" in
            arm64-v8a)   target=aarch64-linux-android ;;
            armeabi-v7a) target=armv7-linux-androideabi ;;
            x86_64)      target=x86_64-linux-android ;;
            x86)         target=i686-linux-android ;;
        esac
        add_target "$target"
        say "Android $abi ($target)"
        cargo ndk -t "$abi" --platform 26 -o "$DIST/android" build --release --lib
        # cargo-ndk menaruh di dist/android/<abi>/libonering_rs.so
        ls -l "$DIST/android/$abi/libonering_rs.so"
    done
}

build_linux() {
    local t
    for t in "${LINUX_ARCHES[@]}"; do
        add_target "$t"
    done
    command -v musl-gcc >/dev/null || warn "musl-gcc tidak ada — x86_64 musl kemungkinan gagal (apt-get install musl-tools)"

    if d=$(musl_arm_tool gcc); then
        export CC_aarch64_unknown_linux_musl="$d/aarch64-linux-musl-gcc"
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$CC_aarch64_unknown_linux_musl"
        MUSL_ARM_STRIP="$d/aarch64-linux-musl-strip"
    else
        warn "toolchain aarch64 musl tidak ditemukan — target arm64 dilewati"
        MUSL_ARM_STRIP=""
        LINUX_ARCHES=(x86_64-unknown-linux-musl)
    fi

    for t in "${LINUX_ARCHES[@]}"; do
        say "Linux $t"
        cargo build --release --target "$t" --bin onering-server --bin sb-check
    done

    mkdir -p "$DIST/linux"
    local src
    src="target/x86_64-unknown-linux-musl/release/onering-server"
    strip --strip-all "$src"
    install -m 0755 "$src" "$DIST/linux/onering-server-linux-amd64"

    if [ -n "$MUSL_ARM_STRIP" ]; then
        src="target/aarch64-unknown-linux-musl/release/onering-server"
        "$MUSL_ARM_STRIP" "$src"
        install -m 0755 "$src" "$DIST/linux/onering-server-linux-arm64"
    fi
    ( cd "$DIST/linux" && sha256sum onering-server-linux-* > SHA256SUMS && cat SHA256SUMS )
}

case "$MODE" in
    # `all`: target yang prasyaratnya hilang dilewati, sisanya tetap dibangun.
    all)     build_android || warn "Android dilewati (lihat pesan di atas)"; build_linux ;;
    android) build_android ;;
    linux)   build_linux ;;
    host)    say "Native host build + tes unit"; cargo test --release; cargo build --release ;;
    *) echo "pakai: build.sh [all|android|linux|host]" >&2; exit 2 ;;
esac

say "Selesai — hasil di $DIST"
find "$DIST" -type f -printf '%10s  %p\n' 2>/dev/null | sort -k2
