# PROGRESS — core-rs (onering-rs)

Catatan kerja repo `masjeho2/core-rs`. Sumber asli ada di
`/root/projek/xraymod/neovpn/core-rs`; repo ini salinan bersih untuk build
lintas arsitektur.

## Status

- [x] Salin sumber dari repo `neovpn` (tanpa `target/`, `.cargo/`, `PROGRESS.md` lama
      yang memuat kredensial akun tes).
- [x] `Cargo.toml`: `android_log-sys` berlaku untuk semua ABI Android
      (`cfg(target_os = "android")`), bukan hanya arm64/armv7.
- [x] `build.sh`: 4 ABI Android + Linux musl amd64/arm64; NDK & linker cross
      dideteksi otomatis (env → PATH → /opt).
- [x] `deploy/build-dist.sh`: linker lewat env, tidak menulis
      `.cargo/config.toml` lagi.
- [x] GitHub Actions `build.yml`.
- [x] Repo di-push; run pertama `main` gagal di job `linux-arm64`.
- [ ] Job `linux-arm64` lulus setelah fix `CC=musl-gcc` (belum diverifikasi).
- [ ] Tag `v0.1.0` membuat Release berisi semua artefak (belum diverifikasi).

## Build lokal (terverifikasi 2026-12-23)

```
cargo test --release          # lulus
./build.sh                    # exit 0
dist/android/{arm64-v8a,armeabi-v7a,x86_64,x86}/libonering_rs.so
dist/linux/onering-server-linux-{amd64,arm64}   # musl statis
dist/linux/SHA256SUMS
```

NDK yang dipakai: `/opt/android-sdk/ndk/28.2.13676358` (sama dengan Gradle
repo `neovpn`). `build.sh` menemukannya sendiri lewat `ANDROID_HOME` atau
`/opt/android-sdk`.

## Insiden CI

**Run 51221106254 (`main`) — job `linux-arm64` gagal.**

```
aws-lc-sys@0.47.0: Compiler family detection failed
  ToolNotFound: failed to find tool "aarch64-linux-musl-gcc"
```

Runner `ubuntu-24.04-arm` adalah arm64 asli, jadi `cargo build --target
aarch64-unknown-linux-musl` tidak butuh cross-compiler — tetapi `aws-lc-sys`
(ditarik rustls) memanggil `CC` untuk target musl dan mencari nama
`aarch64-linux-musl-gcc` yang tidak terpasang.

Perbaikan: pasang `musl-tools` di kedua runner (sebelumnya hanya x86_64), dan
set `CC_aarch64_unknown_linux_musl=musl-gcc` +
`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc`. `musl-gcc` di
runner arm64 adalah native aarch64 musl, jadi aman.

## Keputusan

- **macOS dihapus** dari workflow (permintaan user 2026-12-23). Sisa target
  desktop: Windows x64 saja.
- `vendor/rustls` (rustls 0.23.48 + patch ekstensi `0xFF00` di
  `src/client/onering.rs`) ikut di-commit — dibutuhkan oleh
  `[patch.crates-io]`.
- `Cargo.lock` di-commit agar build rilis deterministik.
- `Cargo.toml` di repo `neovpn` **sengaja tidak diubah** supaya rilis APK
  identik; sinkronkan manual kalau perlu.

## Catatan keamanan

- Tidak ada kredensial di repo ini. UUID di doc-comment
  `src/bin/onering_server.rs` hanya contoh.
- `server.example.json` berisi nilai placeholder.
- File `PROGRESS.md` lama (dengan akun tes) tidak disalin.

## Langkah berikut (kalau perlu)

- Verifikasi ulang job `linux-arm64` setelah push fix.
- Pertimbangkan `cargo test` juga di target Android (saat ini hanya host).
- Tambah cache `Swatinem/rust-cache` untuk memangkas waktu build CI.
