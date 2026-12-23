//! Inbound gRPC (xray "gun") untuk core server.
//!
//! Format mengikuti klien kita (`grpc_dial.rs`) dan xray/sing-box gun:
//!   POST /<serviceName>/Tun  (h2 prior-knowledge, tanpa TLS — TLS diputus
//!   haproxy di skrip install)
//!   tiap message = gRPC frame: flag(1)=0 | len(4 BE) | Hunk proto (0x0A varint len data)
//!
//! Isi Hunk adalah byte-stream protokol: message pertama memuat header
//! trojan/vless/vmess, message berikutnya datanya. Server membalas dengan
//! message yang sama isinya (untuk VLESS/VMess ada header respons di awal).
//!
//! Arsitektur: body h2 dirakit jadi byte-stream lewat `tokio::io::duplex`,
//! lalu handler protokol yang sama dengan WS dipakai (`ws::handle_stream`).

use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::corelog;
use crate::grpc_dial::{grpc_frame, grpc_unframe};
use crate::server::ws::{handle_stream, WsProto};

/// Satu inbound gRPC: port + serviceName + protokol.
#[derive(Clone)]
pub struct GrpcInbound {
    pub tag: String,
    pub listen: String,
    /// `service_name` dari config sing-box (mis. `id-6-vless-grpc`).
    pub service_name: String,
    pub proto: WsProto,
    /// Penghitung byte untuk V2Ray stats API (+ registri user).
    pub counters: std::sync::Arc<crate::server::stats::Counters>,
    pub stats: crate::server::stats::Registry,
}

/// Path hilang -> stream ditolak (UNIMPLEMENTED) tanpa meneruskan ke handler.
pub async fn run_grpc_inbound(inb: GrpcInbound) -> Result<(), String> {
    let listener = TcpListener::bind(&inb.listen)
        .await
        .map_err(|e| format!("bind grpc {}: {e}", inb.listen))?;
    corelog!(
        "[grpc] {} listening {} service={}",
        inb.tag,
        inb.listen,
        inb.service_name
    );
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                corelog!("[grpc] accept {}: {e}", inb.tag);
                continue;
            }
        };
        let inb2 = inb.clone();
        let tag = inb.tag.clone();
        // Batas global yang sama dengan WS: koneksi yang tidak pernah
        // menyelesaikan handshake tidak boleh menumpuk tanpa batas.
        let Ok(permit) = crate::server::ws::conn_sem().clone().try_acquire_owned() else {
            corelog!("[grpc] {tag} {peer}: batas koneksi penuh, ditolak");
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_conn(client, inb2, peer).await {
                corelog!("[grpc] {tag} {peer}: {e}");
            }
        });
    }
}

/// Satu koneksi h2 (bisa banyak stream di dalamnya, masing-masing satu tunnel).
async fn handle_conn(client: TcpStream, inb: GrpcInbound, peer: std::net::SocketAddr) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    // Window besar: default 64 KB membatasi unduhan gRPC (~10 MB/s di loopback).
    // Kerangka frame klien kita 32-64 KB, jadi 1 MB aman untuk max_frame_size.
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(8 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        // Batas stream: jalur `/svc/Tun` bukan rahasia (ada di config klien
        // setiap user), dan header diproses sebelum handshake kredensial.
        // Tanpa batas, satu koneksi anonim bisa membuka ribuan stream, masing-
        // masing 8 MB window + ~1 MB buffer. 64 cukup untuk mux normal.
        .max_concurrent_streams(64)
        .max_frame_size(1024 * 1024);
    let mut conn = builder
        .handshake(client)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;

    while let Some(req) = conn.accept().await {
        let (request, respond) = req.map_err(|e| format!("h2 accept: {e}"))?;
        let inb2 = inb.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream_h2(request, respond, inb2, peer).await {
                corelog!("[grpc] {peer}: {e}");
            }
        });
    }
    Ok(())
}

/// Cocokkan path `/{svc}/{tun}` dengan serviceName config. Service name boleh
/// dikirim dengan escape (`%7C`), jadi bandingkan nilai yang sudah di-escape
/// maupun mentah.
fn path_matches(path: &str, service_name: &str) -> Option<String> {
    let (svc, tun) = crate::grpc_dial::split_service_name(service_name);
    let raw = path.trim_start_matches('/');
    let want = format!("{svc}/{tun}");
    if raw == want {
        return Some(tun);
    }
    // Klien bisa mengirim service_name polos (tanpa /Tun) untuk path ini.
    if raw == svc {
        return Some(tun);
    }
    // Path bisa datang sudah ter-decode (xray membandingkan decoded): coba
    // versi decoded dari path yang sudah di-escape.
    let decoded = pct_decode_path(raw);
    if decoded == want || decoded == svc {
        return Some(tun);
    }
    None
}

/// Percent-decode path menjadi String (UTF-8); byte rusak dibiarkan apa adanya.
/// Hex dibaca dari BYTE, bukan slice `&str`: `&s[i+1..i+3]` panic bila byte
/// sesudah `%` adalah awal karakter multi-byte UTF-8 (`/%€`).
fn pct_decode_path(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_stream_h2(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    inb: GrpcInbound,
    peer: std::net::SocketAddr,
) -> Result<(), String> {
    let path = request.uri().path().to_string();
    if path_matches(&path, &inb.service_name).is_none() {
        corelog!("[grpc] {} path tak cocok: {path}", inb.tag);
        let resp = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(())
            .map_err(|e| e.to_string())?;
        let _ = respond.send_response(resp, true);
        return Ok(());
    }
    if request.method() != http::Method::POST {
        let resp = Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(())
            .map_err(|e| e.to_string())?;
        let _ = respond.send_response(resp, true);
        return Ok(());
    }
    corelog!("[grpc] {} {path} POST", inb.tag);
    // IP klien asli HANYA dipercaya bila koneksi datang dari loopback (haproxy
    // lokal). Inbound juga terbuka langsung di port publik, dan di jalur itu
    // siapa pun bisa mengirim `X-Forwarded-For` palsu untuk memalsukan IP di
    // log akses — mem-bypass limit per-IP dan mencemari daftar online panel.
    let real_ip = if peer.ip().is_loopback() {
        request.headers().get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(|s| s.trim().to_string())
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .or_else(|| request.headers().get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok()))
    } else {
        None
    };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
        .body(())
        .map_err(|e| e.to_string())?;
    let mut tx = respond
        .send_response(resp, false)
        .map_err(|e| format!("send_response: {e}"))?;

    // Duplex kecil membuat relay bolak-balik task per 32 KB; 256 KB jauh lebih
    // sedikit overhead untuk unduhan besar.
    let (h2s, dup) = tokio::io::duplex(256 * 1024);
    let (mut dup_r, mut dup_w) = tokio::io::split(dup);
    let mut body = request.into_body();

    // h2 body -> duplex (untuk handler protokol)
    // Satu frame Hunk maksimal 64 KB payload (client kita memakai 32 KB); frame
    // dengan panjang lebih besar atau buffer yang menumpuk = klien rusak.
    const MAX_FRAME: usize = 1024 * 1024;
    let up = tokio::spawn(async move {
        let mut pend: Vec<u8> = Vec::new();
        while let Some(chunk) = body.data().await {
            let b = match chunk {
                Ok(b) => b,
                Err(_) => break,
            };
            let _ = body.flow_control().release_capacity(b.len());
            pend.extend_from_slice(&b);
            if pend.len() > MAX_FRAME + 5 {
                corelog!("[grpc] frame melebihi batas, stream ditutup");
                let _ = dup_w.shutdown().await;
                return;
            }
            loop {
                match grpc_unframe(&pend) {
                    Ok(Some((payload, consumed))) => {
                        let payload = payload.to_vec();
                        pend.drain(..consumed);
                        if dup_w.write_all(&payload).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        corelog!("[grpc] unframe: {e}");
                        let _ = dup_w.shutdown().await;
                        return;
                    }
                }
            }
        }
        let _ = dup_w.shutdown().await;
    });

    // duplex -> h2 (ke klien).
    // WAJIB reserve_capacity sebelum send_data: tanpa itu klien yang lambat
    // membuat h2 menumpuk seluruh unduhan di memori (dulu 1 GB unduhan =
    // ~1 GB RAM). Flow control di sini yang menghentikan `dup_r`.
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 128 * 1024];
        // JANGAN menunda pengiriman untuk menggabungkan paket: datagram game
        // harus keluar segera. Setiap read yang sudah siap langsung dikirim.
        loop {
            match dup_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let msg = Bytes::from(grpc_frame(&buf[..n]));
                    let need = msg.len();
                    // Tunggu sampai window send stream punya ruang; jangan
                    // antre tanpa batas (h2 akan menampung semuanya di RAM).
                    while tx.capacity() < need {
                        // reserve_capacity meminta window, poll_capacity
                        // menunggu tiap kali DATA terkirim.
                        tx.reserve_capacity(need);
                        match futures_util::future::poll_fn(|cx| tx.poll_capacity(cx)).await {
                            Some(Ok(_)) => {}
                            _ => return None,
                        }
                    }
                    if tx.send_data(msg, false).is_err() {
                        return None;
                    }
                }
            }
        }
        // Tutup stream: trailers grpc-status 0 (yang dicek klien).
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        let _ = tx.send_trailers(t);
        Some(())
    });

    let counted = crate::server::stats::Counted::new(h2s, inb.counters.clone(), inb.stats.clone());
    let res = handle_stream(counted, inb.proto, inb.tag.clone(), Some(peer), real_ip).await;
    // Handler selesai (termasuk saat auth gagal): body klien tidak diperlukan
    // lagi, batalkan pembaca supaya `down` pasti menutup stream dengan trailers.
    // Tanpa ini, klien yang tidak menutup body bisa menggantung stream h2.
    up.abort();
    let _ = down.await;
    res.map_err(|e| e.to_string())
}
