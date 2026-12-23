//! CLI uji handshake onering.
//! Pemakaian:
//!   onering-test "onering:realhost:bughost" 443 /path
//!   onering-test "realhost" 443 /path        (tanpa onering, polos)

use onering_rs::tunneled_ws::{probe_ws, WsOutcome, WsParams};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("Pemakaian: onering-test <sni> <port> <ws-path> [host-header]");
        std::process::exit(2);
    }
    let p = WsParams {
        server_name: args[1].clone(),
        port: args[2].parse().unwrap_or(443),
        path: args[3].clone(),
        extra_host: args.get(4).cloned(),
        inject_ff00: false,
    };
    println!("Uji: sni={} port={} path={}", p.server_name, p.port, p.path);
    println!("({})", onering_rs::tunneled_ws::ff00_note());
    match probe_ws(&p).await {
        WsOutcome::Ok { sni_used, dialed } => {
            println!("✅ Handshake OK — TLS SNI={sni_used}, dial TCP={dialed}, WS 101 Switching Protocols");
        }
        WsOutcome::Err(e) => {
            println!("❌ GAGAL: {e}");
            std::process::exit(1);
        }
    }
}
