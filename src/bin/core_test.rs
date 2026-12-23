//! Core mini M2: socks5 listener + trojan/vless over WS (onering).
//! Pemakaian:
//!   core_test <listen-port> trojan <secret> <sni> <tls-port> <ws-path> [ws-host]
//!   core_test <listen-port> vless  <uuid>   <sni> <tls-port> <ws-path> [ws-host]
//!   core_test <listen-port> vmess  <uuid>   <sni> <tls-port> <ws-path> [ws-host]

use onering_rs::socks5::{run_socks5, Proto};

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 7 {
        eprintln!("Pemakaian: core_test <port> <trojan|vless> <secret> <sni> <tls-port> <ws-path> [ws-host]");
        std::process::exit(2);
    }
    let listen = format!("127.0.0.1:{}", a[1]);
    let proto = match a[2].as_str() {
        "trojan" => Proto::Trojan,
        "vless" => Proto::Vless,
        "vmess" => Proto::Vmess,
        "trojan-grpc" => Proto::TrojanGrpc,
        "vless-grpc" => Proto::VlessGrpc,
        "vmess-grpc" => Proto::VmessGrpc,
        p => {
            eprintln!("proto tidak dikenal: {p}");
            std::process::exit(2);
        }
    };
    let secret = a[3].clone();
    let sni = a[4].clone();
    let tls_port: u16 = a[5].parse().unwrap();
    let ws_path = a[6].clone();
    let ws_host = a.get(7).cloned();
    run_socks5(&listen, proto, secret, sni, tls_port, ws_path, ws_host, std::env::var("INSECURE").map(|v| v != "0").unwrap_or(true), onering_rs::proxy::Proxy::new(std::env::var("PROXY").unwrap_or_default()), std::env::var("GAME").is_ok(), onering_rs::vmess::security_from_name(&std::env::var("VMESS_SEC").unwrap_or_default()))
        .await
        .unwrap();
}
