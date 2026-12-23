# Release musl (static) untuk dist/ di repositori singbox-bot
#
#   ./deploy/build-dist.sh [--prefix /path/repo]
#
# Menghasilkan (di <repo>/dist, default /root/projek/vpn/singbox-bot/dist):
#   onering-server-linux-amd64   x86_64-unknown-linux-musl (static)
#   onering-server-linux-arm64   aarch64-unknown-linux-musl (static)
#   SHA256SUMS
#
# Toolchain sekali saja:
#   rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
#   apt-get install -y musl-tools
#   curl -LO https://musl.cc/aarch64-linux-musl-cross.tgz && tar xzf ... -C /opt
#
# Binary static: tidak bergantung glibc VPS (Ubuntu 20.04/22.04/24.04, Debian 11/12).
set -euo pipefail

cd "$(dirname "$0")/.."

DEST="/root/projek/vpn/singbox-bot/dist"
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) DEST="$2/dist"; shift 2 ;;
        *) echo "pakai: build-dist.sh [--prefix <repo-singbox-bot>]" >&2; exit 2 ;;
    esac
done

# Linker arm64 musl: env > PATH > /opt (musl.cc). Tidak ada hardcode absolute.
MUSL_ARM_CC="${CC_aarch64_unknown_linux_musl:-}"
MUSL_ARM_STRIP="${STRIP_aarch64_unknown_linux_musl:-}"
if [ -z "$MUSL_ARM_CC" ]; then
    if command -v aarch64-linux-musl-gcc >/dev/null; then
        MUSL_ARM_CC="$(command -v aarch64-linux-musl-gcc)"
    elif [ -x /opt/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc ]; then
        MUSL_ARM_CC=/opt/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc
    fi
fi
[ -z "$MUSL_ARM_STRIP" ] && MUSL_ARM_STRIP="$(dirname "$MUSL_ARM_CC")/aarch64-linux-musl-strip"

for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    rustup target list --installed | grep -qx "$t" || rustup target add "$t"
done
command -v musl-gcc >/dev/null || { echo "butuh musl-tools (apt-get install musl-tools)" >&2; exit 1; }
[ -n "$MUSL_ARM_CC" ] && [ -x "$MUSL_ARM_CC" ] || { echo "butuh toolchain arm64 musl (lihat komentar di atas)" >&2; exit 1; }

# Linker diset lewat env, bukan .cargo/config.toml (nilai path lokal tidak
# boleh ikut di-commit).
export CC_aarch64_unknown_linux_musl="$MUSL_ARM_CC"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$MUSL_ARM_CC"

cargo build --release --target x86_64-unknown-linux-musl  --bin onering-server --bin sb-check
cargo build --release --target aarch64-unknown-linux-musl --bin onering-server --bin sb-check

strip --strip-all target/x86_64-unknown-linux-musl/release/onering-server
"$MUSL_ARM_STRIP" target/aarch64-unknown-linux-musl/release/onering-server

mkdir -p "$DEST"
install -m 0755 target/x86_64-unknown-linux-musl/release/onering-server  "$DEST/onering-server-linux-amd64"
install -m 0755 target/aarch64-unknown-linux-musl/release/onering-server "$DEST/onering-server-linux-arm64"
( cd "$DEST" && sha256sum onering-server-linux-amd64 onering-server-linux-arm64 > SHA256SUMS )

echo
echo "Selesai. Sebelum commit, uji tiap binary:"
echo "  $DEST/onering-server-linux-amd64 check -c /etc/sing-box/config.json"
echo "  (arm64: jalankan di VPS arm64 / qemu)"
echo
cat "$DEST/SHA256SUMS"
