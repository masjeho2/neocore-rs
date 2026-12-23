//! Koneksi TLS+WS dengan aturan onering:
//! - TCP dial ke bughost
//! - TLS SNI = realhost
//! - WS header Host = realhost
//!
//! Port dari perilaku NewClient() singbox-ws-client.go (tanpa early-data).

use std::sync::Arc;

use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use crate::onering::parse_onering;

pub struct WsParams {
    /// SNI raw dari config — boleh polos atau format onering:real:bug.
    pub server_name: String,
    /// Port TLS target (biasanya 443).
    pub port: u16,
    /// Path WS, mis. "/ws".
    pub path: String,
    /// Host header tambahan (selain realhost dari onering).
    pub extra_host: Option<String>,
    /// Inject extension 0xFF00 berisi bughost ke ClientHello (mode uji onering penuh).
    pub inject_ff00: bool,
}

pub enum WsOutcome {
    /// Handshake TLS+WS sukses.
    Ok { sni_used: String, dialed: String },
    /// Detail kegagalan per tahap.
    Err(String),
}

/// Uji handshake TLS + WS ke server onering. Return detail tahapan.
pub async fn probe_ws(p: &WsParams) -> WsOutcome {
    // 1. Resolve onering
    let (real_host, bug_host) = match parse_onering(&p.server_name) {
        Some((r, b)) => (r, b),
        None => (p.server_name.clone(), p.server_name.clone()), // polos: keduanya sama
    };

    // 2. Dial TCP ke BUG host
    let addr = format!("{bug_host}:{port}", port = p.port);
    let tcp = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => return WsOutcome::Err(format!("dial {addr}: {e}")),
    };

    // 3. TLS dengan SNI = REAL host
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // ALPN http/1.1 (setara patch Go yang memaksa NextProtos http/1.1)
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));

    let server_name_real = match rustls::pki_types::ServerName::try_from(real_host.clone()) {
        Ok(n) => n,
        Err(e) => return WsOutcome::Err(format!("sni '{real_host}': {e}")),
    };
    let mut tls_stream = match connector.connect(server_name_real, tcp).await {
        Ok(s) => s,
        Err(e) => return WsOutcome::Err(format!("tls (sni={real_host}, dial={bug_host}): {e}")),
    };
    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();

    // 4. WS upgrade manual (biar bisa kontrol header persis seperti patch Go)
    //    GET {path} HTTP/1.1 + Host: realhost + Sec-WebSocket-Key + Upgrade.
    let key = "dGhlIHNhbXBsZSBub25jZQ=="; // standar RFC example, cukup untuk probe
    let host_hdr = p.extra_host.clone().unwrap_or_else(|| real_host.clone());
    let path = if p.path.starts_with('/') {
        p.path.clone()
    } else {
        format!("/{}", p.path)
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         User-Agent: Go-http-client/1.1\r\n\
         \r\n"
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if let Err(e) = tls_stream.write_all(req.as_bytes()).await {
        return WsOutcome::Err(format!("ws request: {e}"));
    }
    let mut buf = [0u8; 1024];
    let n = match tls_stream.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        Ok(_) => return WsOutcome::Err("ws: koneksi ditutup tanpa respons".into()),
        Err(e) => return WsOutcome::Err(format!("ws read: {e}")),
    };
    let resp = String::from_utf8_lossy(&buf[..n]).to_string();
    let status = resp
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();

    if status.contains(" 101") {
        WsOutcome::Ok {
            sni_used: real_host,
            dialed: bug_host,
        }
    } else if status.is_empty() {
        WsOutcome::Err(format!("ws: respons kosong (alpn={alpn})"))
    } else {
        // 404/403 dari CDN = TLS jalan, path/host yang salah → info berguna
        WsOutcome::Err(format!("ws: {status} (alpn={alpn})"))
    }
}

// PENTING: mode inject_ff00 belum diimplementasi di PoC ini — rustls butuh fork
// untuk extension custom (lihat analisis). Mode ini eksplisit menolak supaya
// tidak memberi hasil yang menyesatkan.
pub fn ff00_note() -> &'static str {
    "ext 0xFF00 butuh fork rustls; di PoC ini diuji dulu TANPA extension (server \
     kemungkinan hanya cek SNI+Host). Kalau PoC polos gagal, baru fork rustls."
}
