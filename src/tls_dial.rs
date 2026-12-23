//! Dial TLS (SNI=realhost, TCP=bughost) -> WebSocket (tungstenite, Host=realhost)
//! -> header protocol -> kembalikan duplex koneksi tunnel.
//!
//! Satu tipe WS untuk semua jalur: `WebSocketStream<Conn>` — `Conn` bisa plain
//! TCP (mode lab `notls:`) atau TLS. Trojans/VLESS/VMess semuanya memakai tipe
//! ini sehingga pump TCP maupun UDP bisa generik.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::SinkExt;
use tokio::net::TcpStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

use crate::trojan::TargetAddr;

/// Timeout handshake TLS + WS. Tanpa batas, jalur lossy bisa menggantung
/// puluhan detik (retransmisi kernel) sementara aplikasi menunggu.
pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

/// Serialisasi penulisan ekstensi 0xFF00 di ClientHello: `set_pending` dan
/// encode ClientHello (terjadi sinkron di dalam `TlsConnector::connect`)
/// dijaga satu lock supaya handshake paralel tidak saling menimpa bug host.
pub(crate) static ONERING_ENCODE_LOCK: Mutex<()> = Mutex::new(());

pub fn resolve(sni: &str) -> (String, String) {
    // Mode lab tanpa TLS: "notls:<host>" -> (host, notls)
    if let Some(h) = sni.strip_prefix("notls:") {
        return (h.to_string(), "notls".to_string());
    }
    // Profil nyata dengan security=none (mis. trojan di port 80): TCP polos,
    // tanpa TLS sama sekali. Ditandai "plain:<host>" oleh lapisan Kotlin.
    if let Some(h) = sni.strip_prefix("plain:") {
        return (h.to_string(), "notls".to_string());
    }
    crate::onering::parse_onering(sni).unwrap_or_else(|| (sni.to_string(), sni.to_string()))
}

/// Cache ClientConfig per (allow_insecure, ALPN). PENTING: store session
/// ticket TLS ada di dalam ClientConfig — dulu config dibuat baru per
/// handshake sehingga resumption tidak pernah terjadi dan setiap koneksi
/// mengirim ulang sertifikat server (beberapa KB, rentan hilang di jalur
/// lossy). Dengan config bersama, handshake berikutnya memakai PSK TLS 1.3.
static TLS_CONFIGS: Mutex<Vec<((bool, Vec<Vec<u8>>), Arc<ClientConfig>)>> =
    Mutex::new(Vec::new());

/// ClientConfig TLS: verifier NoVerify (allowInsecure) atau webpki standar.
/// alpn: b"http/1.1" (WS) atau b"h2" (gRPC).
pub(crate) fn tls_config(allow_insecure: bool, alpn: &[&[u8]]) -> Result<ClientConfig, String> {
    let alpn_key: Vec<Vec<u8>> = alpn.iter().map(|a| a.to_vec()).collect();
    let key = (allow_insecure, alpn_key.clone());
    if let Ok(g) = TLS_CONFIGS.lock() {
        if let Some((_, cfg)) = g.iter().find(|(k, _)| k == &key) {
            return Ok((**cfg).clone());
        }
    }
    let mut cfg = if allow_insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::insecure::NoVerify))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_key.clone();
    // Resumption sengaja DIMATIKAN: pada bug-host/proxy ini, ClientHello
    // dengan PSK tiket lama ditolak server dengan fatal alert DecryptError
    // (tiket lintas edge tidak selalu cocok). Handshake penuh lebih stabil.
    cfg.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let arc = Arc::new(cfg);
    if let Ok(mut g) = TLS_CONFIGS.lock() {
        g.push((key, arc.clone()));
    }
    Ok((*arc).clone())
}

fn push_hex(v: &mut Vec<u8>, b: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    v.push(HEX[(b >> 4) as usize]);
    v.push(HEX[(b & 0xF) as usize]);
}

/// Versi publik untuk pemakaian modul lain (grpc).
pub(crate) fn push_hex_pub(v: &mut Vec<u8>, b: u8) {
    push_hex(v, b);
}

/// Stream generik: TCP plain atau TLS.
pub enum Conn {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}
impl tokio::io::AsyncRead for Conn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl tokio::io::AsyncWrite for Conn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Duplex tunnel: satu tipe untuk semua protokol.
pub type WsStream = tokio_tungstenite::WebSocketStream<Conn>;
/// Alias lama (sama dengan WsStream) — dipertahankan untuk pemanggil lama.
pub type WsTunnel = WsStream;
/// Alias lama untuk jalur vmess (kini identik).
pub type VmWs = WsStream;

/// Buka koneksi TLS (SNI=realhost, dial bug_host) + upgrade WebSocket.
/// `notls` (bug_host == "notls") melewati TLS — hanya untuk lab.
/// `proxy`: dial TCP lewat proxy opsional (lihat crate::proxy).
pub async fn open_ws(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    allow_insecure: bool,
    proxy: &crate::proxy::Proxy,
) -> Result<WsStream, String> {
    let notls = bug_host == "notls";
    let dial_host = if notls { real_host } else { bug_host };
    let addr = format!("{dial_host}:{port}");
    let tcp = proxy.dial(&addr).await?;
    // Latensi: jangan tunggu Nagle menggabungkan paket kecil (penting untuk
    // datagram game / request-respons pendek).
    let _ = tcp.set_nodelay(true);

    let stream: Conn = if notls {
        Conn::Plain(tcp)
    } else {
        // allowInsecure: bughost CDN (mis. support.zoom.us) tidak punya cert untuk realhost.
        let cfg = tls_config(allow_insecure, &[b"http/1.1"])?;
        let tls_connector = TlsConnector::from(Arc::new(cfg));
        let sni = rustls::pki_types::ServerName::try_from(real_host.to_string())
            .map_err(|e| format!("sni '{real_host}': {e}"))?;
        // onering: pasang bug host untuk extension 0xFF00 di ClientHello
        // (vendored rustls). Encode ClientHello terjadi sinkron di dalam
        // `connect()`, jadi set_pending + connect dijaga lock yang sama.
        let tls = {
            let _guard = ONERING_ENCODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            rustls::client::onering::set_pending(bug_host.to_string());
            tls_connector.connect(sni, tcp)
        };
        let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, tls)
            .await
            .map_err(|_| format!("tls handshake timeout {}s", TLS_HANDSHAKE_TIMEOUT.as_secs()))?
            .map_err(|e| format!("tls: {e}"))?;
        Conn::Tls(tls)
    };

    let path = if ws_path.starts_with('/') { ws_path.to_string() } else { format!("/{ws_path}") };
    // Scheme ws (bukan wss): tungstenite tidak membungkus TLS lagi.
    let ws_url = format!("ws://{real_host}:{port}{path}");
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| format!("ws req url: {e}"))?;
    let host_val = ws_host_override.unwrap_or(real_host);
    req.headers_mut()
        .insert("Host", HeaderValue::from_str(host_val).map_err(|e| format!("host hdr: {e}"))?);

    let (ws, resp) = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(req, stream, None),
    )
    .await
    .map_err(|_| format!("ws upgrade timeout {}s", TLS_HANDSHAKE_TIMEOUT.as_secs()))?
    .map_err(|e| format!("ws upgrade: {e}"))?;
    if resp.status().as_u16() != 101 {
        return Err(format!("ws: {}", resp.status()));
    }
    Ok(ws)
}

/// Header trojan (hex sha224 + CRLF + CMD + addr + port + CRLF).
pub fn trojan_head(password: &str, target: &TargetAddr, port: u16, command: u8) -> Vec<u8> {
    use sha2::{Digest, Sha224};
    let mut head = Vec::with_capacity(64);
    for b in Sha224::digest(password.as_bytes()) {
        push_hex(&mut head, b);
    }
    head.extend_from_slice(b"\r\n");
    head.push(command);
    target.push_addr(&mut head);
    head.extend_from_slice(&port.to_be_bytes());
    head.extend_from_slice(b"\r\n");
    head
}

/// Header VLESS (VER | UUID16 | ADDONS_LEN=0 | CMD | PORT | ATYP | ADDR).
/// `command`: 0x01 TCP, 0x02 UDP.
pub fn vless_head(uuid: &str, target: &TargetAddr, port: u16, command: u8) -> Result<Vec<u8>, String> {
    let uuid_bytes = parse_uuid(uuid).ok_or_else(|| format!("uuid tidak valid: {uuid}"))?;
    let mut head = Vec::with_capacity(48);
    head.push(0x00); // version
    head.extend_from_slice(&uuid_bytes);
    head.push(0x00); // addons length = 0 (tanpa flow)
    head.push(command);
    head.extend_from_slice(&port.to_be_bytes());
    match target {
        TargetAddr::IPv4(o) => {
            head.push(0x01);
            head.extend_from_slice(o);
        }
        TargetAddr::IPv6(o) => {
            head.push(0x04);
            head.extend_from_slice(o);
        }
        TargetAddr::Domain(d) => {
            head.push(0x02); // VLESS memakai ATYP domain 0x02 (beda dengan socks/trojan 0x03)
            head.push(d.len() as u8);
            head.extend_from_slice(d.as_bytes());
        }
    }
    Ok(head)
}

/// Buka tunnel trojan-over-WS (onering aware). Header Trojan dikirim sebagai
/// frame binary pertama. `command`: CMD_CONNECT (0x01) atau CMD_UDP (0x03).
#[allow(clippy::too_many_arguments)]
pub async fn connect_trojan_ws(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    password: &str,
    target: &TargetAddr,
    target_port: u16,
    allow_insecure: bool,
    command: u8,
    proxy: &crate::proxy::Proxy,
) -> Result<WsStream, String> {
    let mut ws = open_ws(real_host, bug_host, port, ws_path, ws_host_override, allow_insecure, proxy).await?;
    ws.send(Message::Binary(trojan_head(password, target, target_port, command)))
        .await
        .map_err(|e| format!("trojan hdr: {e}"))?;
    Ok(ws)
}

/// Buka tunnel VLESS-over-WS (onering aware). `uuid` format teks 36 char.
/// `command`: CMD_TCP (0x01) atau CMD_UDP (0x02).
#[allow(clippy::too_many_arguments)]
pub async fn connect_vless_ws(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    uuid: &str,
    target: &TargetAddr,
    target_port: u16,
    allow_insecure: bool,
    command: u8,
    proxy: &crate::proxy::Proxy,
) -> Result<WsStream, String> {
    let mut ws = open_ws(real_host, bug_host, port, ws_path, ws_host_override, allow_insecure, proxy).await?;
    ws.send(Message::Binary(vless_head(uuid, target, target_port, command)?))
        .await
        .map_err(|e| format!("vless hdr: {e}"))?;
    Ok(ws)
}

/// Buka tunnel VMess-over-WS (onering aware). Payload body disandikan sendiri
/// oleh `DataCipher` (lihat vmess.rs) — dial di sini hanya mengurus transport.
#[allow(clippy::too_many_arguments)]
pub async fn connect_vmess_ws(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    uuid: &str,
    target: &TargetAddr,
    target_port: u16,
    allow_insecure: bool,
) -> Result<(WsStream, crate::vmess::DataCipher, crate::vmess::RespKeys), String> {
    connect_vmess_ws_cmd(real_host, bug_host, port, ws_path, ws_host_override, uuid, target,
        target_port, allow_insecure, crate::vmess::CMD_TCP, &crate::proxy::Proxy::none()).await
}

/// Sama seperti `connect_vmess_ws`, tapi bisa memilih command (0x01 TCP,
/// 0x02 UDP). Command memengaruhi framing body di sisi server.
#[allow(clippy::too_many_arguments)]
pub async fn connect_vmess_ws_cmd(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    uuid: &str,
    target: &TargetAddr,
    target_port: u16,
    allow_insecure: bool,
    command: u8,
    proxy: &crate::proxy::Proxy,
) -> Result<(WsStream, crate::vmess::DataCipher, crate::vmess::RespKeys), String> {
    connect_vmess_ws_sec(
        real_host, bug_host, port, ws_path, ws_host_override, uuid, target, target_port,
        allow_insecure, command, crate::vmess::SECURITY_AES128GCM, proxy,
    )
    .await
}

/// Sama dengan `connect_vmess_ws_cmd`, tetapi byte `security` header eksplisit.
#[allow(clippy::too_many_arguments)]
pub async fn connect_vmess_ws_sec(
    real_host: &str,
    bug_host: &str,
    port: u16,
    ws_path: &str,
    ws_host_override: Option<&str>,
    uuid: &str,
    target: &TargetAddr,
    target_port: u16,
    allow_insecure: bool,
    command: u8,
    security: u8,
    proxy: &crate::proxy::Proxy,
) -> Result<(WsStream, crate::vmess::DataCipher, crate::vmess::RespKeys), String> {
    let mut ws = open_ws(real_host, bug_host, port, ws_path, ws_host_override, allow_insecure, proxy).await?;
    let (header, cipher, resp_keys) =
        crate::vmess::new_session_cmd_sec(uuid, target, target_port, command, security)?;
    ws.send(Message::Binary(header))
        .await
        .map_err(|e| format!("vmess hdr: {e}"))?;
    Ok((ws, cipher, resp_keys))
}

/// Parse UUID teks (36 char dengan strip) -> [u8; 16].
/// Iterasi atas CHUNK 2 CHAR, bukan indeks BYTE: `hex.len()` adalah panjang
/// byte, sehingga UUID berisi karakter multi-byte (`é`) dulu panic di
/// `&hex[i*2..i*2+2]` ("not a char boundary") alih-alih ditolak rapi.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: Vec<char> = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        let hi = hex[i * 2].to_digit(16)?;
        let lo = hex[i * 2 + 1].to_digit(16)?;
        *b = (hi * 16 + lo) as u8;
    }
    Some(out)
}
