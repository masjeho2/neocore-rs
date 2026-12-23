# onering-rs

Inti (core) proxy NeoVPN dalam Rust: satu library yang dipakai sebagai

- **`.so` Android** — `libonering_rs.so` dipanggil lewat JNI oleh aplikasi NeoVPN
  (`com.neovpn.handler.RustCore`), menerima koneksi SOCKS5 dari `hev-socks5-tunnel`
  dan meneruskannya ke server.
- **`onering-server` Linux** — drop-in pengganti binary `sing-box` pada VPS
  (argumen gaya `-D <dir> run -c <file>` diterima, unit systemd tidak berubah).

Protokol yang didukung: **trojan, vless, vmess** di atas **WS** dan **gRPC**,
plus UDP (UDP ASSOCIATE, VLESS XUDP, dan jalur UDP-over-gRPC).

## Arsitektur

```
aplikasi  ──SOCKS5──▶  onering-rs  ──TLS(SNI onering/dsni)──▶  server
                                    └── WS / gRPC / UDP ────┘
```

Opsi "onering" (dipinjam dari patch Go aslinya): SNI berformat
`onering:realhost:bughost` — TLS di-dial ke `bughost` tetapi SNI & Host WS
memakai `realhost`, sehingga domain asli tetap tersembunyi.

## Build

### Semua arsitektur (lokal)

```bash
./build.sh            # Android 4 ABI + Linux musl (amd64/arm64)
./build.sh android    # hanya .so -> dist/android/<abi>/libonering_rs.so
./build.sh linux      # hanya onering-server -> dist/linux/
./build.sh host       # build native + tes unit
```

Prasyarat per target:

| Target | Butuh |
| --- | --- |
| Android | `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android`, `cargo install cargo-ndk`, `ANDROID_NDK_HOME` |
| Linux musl | `rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl`, `musl-tools` |
| Linux arm64 cross | [musl.cc](https://musl.cc) `aarch64-linux-musl-cross` di `/opt`, atau set `CC_aarch64_unknown_linux_musl` |

Script tidak meng-hardcode path toolchain: linker dicari lewat env → `PATH` →
`/opt`, lalu target yang tidak didukung dilewati dengan peringatan.

### GitHub Actions

`.github/workflows/build.yml` membangun semuanya untuk **linux-x64, linux-arm64,
macos-arm64, windows-x64** dan mengunggah artefak. Push tag `v*` membuat
Release dengan semua binary + `.so` Android.

## Pakai binary Linux

```bash
./onering-server --config /etc/sing-box/server.json       # gaya onering
./onering-server check -c /etc/sing-box/config.json       # validasi config
```

`deploy/install.sh` memasangnya sebagai pengganti `/usr/bin/sing-box`
(backup binary lama otomatis) — lihat komentar di dalamnya.

## Pakai sebagai library Android

Salin `dist/android/<abi>/libonering_rs.so` ke `app/src/main/jniLibs/<abi>/`
di repo aplikasi NeoVPN, atau jalankan Gradle yang memanggil `cargo ndk`
(salinan `core-rs` juga ada di repo `neovpn`).

## Catatan repo

- `vendor/rustls` adalah rustls 0.23 dengan patch ekstensi TLS `0xFF00`
  (opsional, untuk bug-host). Lihat `[patch.crates-io]` di `Cargo.toml`.
- `Cargo.lock` di-commit agar build rilis deterministik.
- `deploy/build-dist.sh` hanya untuk repo `singbox-bot`; untuk rilis umum
  gunakan `./build.sh`.

## Lisensi

Belum ditentukan.
