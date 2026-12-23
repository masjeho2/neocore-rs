#!/usr/bin/env bash
# Pasang onering-server sebagai pengganti binary sing-box pada server yang
# sudah disiapkan skrip masjeho2/singbox-bot.
#
#   install.sh <path/onering-server> [<path/sb-check>]
#
# Yang dilakukan:
#   1. backup binary lama /usr/bin/sing-box
#   2. salin onering-server -> /usr/bin/sing-box (argumen gaya sing-box
#      `-D <dir> run -c <file>` diterima, jadi unit systemd tidak diubah)
#   3. validasi config dengan sb-check sebelum restart
#   4. hapus unit api-server.js lama (PM2 `api`) karena agent API 3030 kini
#      dijalankan oleh core, lalu restart unit `sing-box`
#
# Tidak mengubah config.json, haproxy, protos, maupun database panel.
set -euo pipefail

BIN="${1:?pakai: install.sh <onering-server> [<sb-check>]}"
CHECK="${2:-}"
TARGET=/usr/bin/sing-box
CONFIG=/etc/sing-box/config.json
STAMP=$(date +%Y%m%d-%H%M%S)

[ -x "$BIN" ] || { echo "bukan executable: $BIN" >&2; exit 1; }
[ -f "$CONFIG" ] || { echo "config tidak ada: $CONFIG" >&2; exit 1; }

if [ -x "$TARGET" ] && ! "$TARGET" --help 2>&1 | grep -q onering-server; then
    cp -a "$TARGET" "$TARGET.orig.$STAMP"
    echo "backup binary lama: $TARGET.orig.$STAMP"
fi

if [ -n "$CHECK" ] && [ -x "$CHECK" ]; then
    "$CHECK" --config "$CONFIG"
    echo "config lolos validasi"
fi

install -m 0755 "$BIN" "$TARGET"
systemctl daemon-reload

# Agent API lama (PM2) memakai port 3030 — core sekarang yang memegang port itu.
if command -v pm2 >/dev/null 2>&1; then
    pm2 delete api >/dev/null 2>&1 || true
    pm2 save >/dev/null 2>&1 || true
    echo "PM2 proses 'api' dihentikan (agent API 3030 pindah ke core)"
fi
systemctl stop singbox-api 2>/dev/null || true
systemctl disable singbox-api 2>/dev/null || true

systemctl restart sing-box
sleep 1
systemctl --no-pager --lines=20 status sing-box || true
echo
echo "API key panel: cek kotak 🔑 di log (journalctl -u sing-box), atau file /root/api/.server.key"
echo "Selesai. Test: curl -H 'X-API-Key: <key>' http://127.0.0.1:3030/api/ping"
