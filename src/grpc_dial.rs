//! gRPC transport (xray "gun" mode) over onering TLS.
//!
//! Wire format (gRPC over HTTP/2):
//!   POST /<serviceName>/Tun HTTP/2
//!   content-type: application/grpc
//!   te: trailers
//!   [HTTP/2 DATA frames, masing2 berisi gRPC message:]
//!     1 byte compressed-flag (0) | 4 byte length BE | payload Hunk.data
//!   Akhir stream: DATA kosong (END_STREAM) + server membalas trailers (grpc-status).
//! Payload protocol (trojan/vless header atau vmess chunk) dikirim sebagai isi
//! message gRPC — 1 message per chunk, 1 DATA frame per message.

use http::Request;
use tokio::io::{AsyncRead, AsyncWrite};

/// Path escape sederhana (url.PathEscape per segmen) — xray config.go getServiceName.
/// Nama layanan biasa (tanpa '/') tidak butuh escape; tetap sediakan untuk aman.
fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Info stream gRPC dari config serviceName (xray getServiceName/getTunStreamName):
///   "svc"        -> path /svc/Tun
///   "/a/b/TunX"  -> service "a/b", tun "TunX"
pub fn split_service_name(service_name: &str) -> (String, String) {
    if !service_name.starts_with('/') {
        return (path_escape(service_name), "Tun".to_string());
    }
    // Tanpa pemisah sesudah slash awal: "/" -> ("", "Tun"), "/Tun" -> ("", "Tun").
    // (Kode lama memakai unwrap_or(1) dan panic untuk "/" karena slice 2.. pada
    // string 1 byte, serta menghasilkan tun "un" untuk "/Tun".)
    let rest = &service_name[1..];
    let Some(last) = rest.rfind('/') else {
        let tun = if rest.is_empty() { "Tun" } else { rest };
        return (String::new(), tun.to_string());
    };
    let svc: Vec<&str> = rest[..last].split('/').collect();
    let tun = &rest[last + 1..];
    (svc.iter().map(|s| path_escape(s)).collect::<Vec<_>>().join("/"), tun.to_string())
}

/// Enkapsulasi payload jadi 1 gRPC message:
/// proto Hunk{data=1} -> tag 0x0A + varint len + payload,
/// lalu frame gRPC: flag(0) + 4 byte length BE + proto Hunk.
pub fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    // proto-serialize Hunk
    let mut hunk = Vec::with_capacity(5 + payload.len() + (payload.len() / 128) + 2);
    hunk.push(0x0A); // field 1, wire type 2
    let mut l = payload.len();
    loop {
        let mut b = (l & 0x7F) as u8;
        l >>= 7;
        if l > 0 { b |= 0x80; }
        hunk.push(b);
        if l == 0 { break; }
    }
    hunk.extend_from_slice(payload);
    // gRPC frame
    let mut m = Vec::with_capacity(5 + hunk.len());
    m.push(0u8); // compressed flag = 0
    m.extend_from_slice(&(hunk.len() as u32).to_be_bytes());
    m.extend_from_slice(&hunk);
    m
}

/// Parse 1 message gRPC dari buffer. Kembalikan (payload, total_len_frame)
/// atau None jika belum lengkap. Err jika format rusak.
pub fn grpc_unframe(buf: &[u8]) -> Result<Option<(&[u8], usize)>, String> {
    if buf.len() < 5 {
        return Ok(None);
    }
    if buf[0] != 0 {
        return Err("grpc: compressed flag != 0".into());
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    // Batas: kerangka klien kita <= 1 MB (32-64 KB chunk). Tanpa cap, server
    // jahat bisa mendeklarasikan 4 GB dan pemanggil menumpuk buffer sampai OOM.
    const MAX_MSG: usize = 16 * 1024 * 1024;
    if len > MAX_MSG {
        return Err(format!("grpc: pesan {len} byte melebihi batas {MAX_MSG}"));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let msg = &buf[5..5 + len];
    // parse proto Hunk: harus tag 0x0A
    if msg.is_empty() || msg[0] != 0x0A {
        return Err("grpc: hunk bukan field 1 bytes".into());
    }
    // varint len
    let mut hl: usize = 0;
    let mut shift = 0;
    let mut i = 1;
    loop {
        if i >= msg.len() { return Ok(None); } // varint belum lengkap (jarang)
        hl |= ((msg[i] & 0x7F) as usize) << shift;
        shift += 7;
        i += 1;
        if msg[i - 1] & 0x80 == 0 { break; }
        if shift > 35 { return Err("grpc: varint hunk terlalu panjang".into()); }
    }
    if msg.len() < i + hl {
        return Ok(None);
    }
    Ok(Some((&msg[i..i + hl], 5 + len)))
}

/// Buka tunnel gRPC (onering aware): TCP ke bughost, TLS SNI=realhost,
/// HTTP/2 POST ke /<service>/<tun>. Kembalikan (stream kirim, response future).
///
/// `no_tls` = true melewati TLS sepenuhnya (profil security=none). Dibawa
/// sebagai parameter tersendiri, bukan lewat sentinel bug_host, supaya
/// Host/authority tetap memakai hostname asli. Hanya dipakai outbound gRPC
/// (client_async kedua tidak ada di sini), jadi aman.
pub async fn connect_grpc(
    real_host: &str,
    bug_host: &str,
    port: u16,
    service_name: &str,
    authority: Option<&str>,
    allow_insecure: bool,
    no_tls: bool,
    proxy: &crate::proxy::Proxy,
) -> Result<(h2::SendStream<bytes::Bytes>, h2::client::ResponseFuture), String> {
    let notls = no_tls || bug_host == "notls";
    let dial_host = if notls { real_host } else { bug_host };
    let addr = format!("{dial_host}:{port}");
    let tcp = proxy.dial(&addr).await?;
    // Latensi: matikan Nagle (paket kecil tidak ditahan menunggu ACK).
    let _ = tcp.set_nodelay(true);

    let stream: Box<dyn UnpinStream> = if notls {
        Box::new(tcp)
    } else {
        let cfg = crate::tls_dial::tls_config(allow_insecure, &[b"h2"])?;
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let sni = rustls::pki_types::ServerName::try_from(real_host.to_string())
            .map_err(|e| format!("sni '{real_host}': {e}"))?;
        let tls = {
            let _guard = crate::tls_dial::ONERING_ENCODE_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rustls::client::onering::set_pending(bug_host.to_string());
            connector.connect(sni, tcp)
        };
        let tls = tokio::time::timeout(crate::tls_dial::TLS_HANDSHAKE_TIMEOUT, tls)
            .await
            .map_err(|_| {
                format!(
                    "tls handshake timeout {}s",
                    crate::tls_dial::TLS_HANDSHAKE_TIMEOUT.as_secs()
                )
            })?
            .map_err(|e| format!("tls: {e}"))?;
        Box::new(tls)
    };

    // Window besar: default h2 (64 KB) membatasi throughput gRPC ke ~16 MB/s
    // per RTT. Client meminta 8 MB stream / 4 MB koneksi.
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(8 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(1024 * 1024);
    let (mut client, conn) = tokio::time::timeout(
        crate::tls_dial::TLS_HANDSHAKE_TIMEOUT,
        builder.handshake(stream),
    )
    .await
    .map_err(|_| "h2 handshake timeout".to_string())?
    .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            if std::env::var("GRPC_DEBUG").is_ok() {
                eprintln!("[h2-conn] selesai dgn err: {e}");
            }
        } else if std::env::var("GRPC_DEBUG").is_ok() {
            eprintln!("[h2-conn] selesai bersih");
        }
    });

    let mut ready = client
        .ready()
        .await
        .map_err(|e| format!("h2 ready: {e}"))?;
    let (svc, tun) = split_service_name(service_name);
    let path = format!("/{svc}/{tun}");
    let auth = authority.unwrap_or(real_host);
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{auth}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.60.0")
        .body(())
        .map_err(|e| format!("h2 req: {e}"))?;
    let (response, send_stream) = ready
        .send_request(req, false)
        .map_err(|e| format!("h2 send: {e}"))?;
    Ok((send_stream, response))
}

trait UnpinStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> UnpinStream for T {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_frame_roundtrip() {
        let f = grpc_frame(b"hello");
        // Hunk proto: 0A 05 "hello"; gRPC frame: 00 + len4 + proto
        assert_eq!(&f, &[0, 0, 0, 0, 7, 0x0A, 5, b'h', b'e', b'l', b'l', b'o']);
        let (p, n) = grpc_unframe(&f).unwrap().unwrap();
        assert_eq!(p, b"hello");
        assert_eq!(n, 12);
        // payload > 127 bytes (multi-byte varint)
        let big = vec![7u8; 300];
        let f2 = grpc_frame(&big);
        let (p2, n2) = grpc_unframe(&f2).unwrap().unwrap();
        assert_eq!(p2, &big[..]);
        assert_eq!(n2, f2.len());
        // partial buffer
        assert!(grpc_unframe(&f2[..6]).unwrap().is_none());
    }

    #[test]
    fn split_service_names() {
        assert_eq!(split_service_name("id-1-grpc"), ("id-1-grpc".into(), "Tun".into()));
        assert_eq!(split_service_name("/my/svc/TunX"), ("my/svc".into(), "TunX".into()));
        assert_eq!(split_service_name("/svc|TunA/TunA|TunB"), ("svc%7CTunA".into(), "TunA|TunB".into()));
    }
}
