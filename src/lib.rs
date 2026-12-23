//! onering-rs — port patch onering sing-box (Go) ke Rust.
//!
//! Logika sama dengan patches/singbox-ws-client.go + singbox-utls-client.go:
//! 1. Parse SNI "onering:realhost:bughost" / "dsni:realhost:bughost"
//! 2. Dial TCP ke bughost, TLS SNI = realhost
//! 3. (Opsi) custom TLS extension 0xFF00 berisi bughost di ClientHello
//!    — hanya jika server memeriksanya; default off, diuji di PoC.
//! 4. WS upgrade dengan header Host: realhost

pub mod onering;
pub mod proxy;
pub mod tunneled_ws;
pub mod trojan;
pub mod tls_dial;
pub mod socks5;
pub mod wsframe;
pub mod insecure;
pub mod vless;
pub mod vmess;
pub mod grpc_dial;
pub mod udp;
pub mod udp_grpc;
pub mod log;
pub mod conns;
pub mod dns;

// Core server (bin onering-server). Tidak dipakai build Android.
#[cfg(not(target_os = "android"))]
pub mod server;

#[cfg(target_os = "android")]
pub mod jni;
