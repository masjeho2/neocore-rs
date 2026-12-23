//! Inbound WebSocket untuk core server.
//!
//! Meniru perilaku sing-box/xray yang dipakai skrip install (WS polos di port
//! 10001-10003): server menerima upgrade `GET`, lalu frame binary berisi header
//! protokol + data. Tidak ada prelude PATCH (itu khusus SSH, bukan xray).
//!
//! Arsitektur: WebSocket dibungkus menjadi satu stream AsyncRead+AsyncWrite
//! lewat `tokio::io::duplex`, sehingga handler protokol bisa membaca header
//! dan langsung relay TCP dengan `tokio::io::copy`.

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderMap;
use tokio_tungstenite::tungstenite::Message;

use crate::corelog;
use crate::server::proto::{self, UdpProto};

/// Satu inbound WS: port, path, dan protokol/identitas user.
#[derive(Clone)]
pub struct WsInbound {
    pub tag: String,
    pub listen: String,
    pub path: String,
    /// `max_early_data` dari config sing-box. 0 = tidak ada early data.
    pub max_early_data: usize,
    /// Nama header pembawa early data (`early_data_header_name`).
    pub early_data_header: String,
    pub proto: WsProto,
    /// Penghitung byte untuk V2Ray stats API (+ registri user).
    pub counters: std::sync::Arc<crate::server::stats::Counters>,
    pub stats: crate::server::stats::Registry,
}

#[derive(Clone)]
pub enum WsProto {
    Trojan { users: Vec<(String, String)> },
    Vless { users: Vec<(String, String)> },
    Vmess { users: Vec<(String, String)> },
}

/// Daftar kredensial yang diterima satu inbound, dari `users` di config.
/// Bot menambah/menghapus user di sini (sing-box schema: `{name, uuid}` /
/// `{name, password}`), jadi semua entri harus diterima, bukan hanya yang
/// pertama.
pub fn users_of(inb_json: &serde_json::Value, proto: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(arr) = inb_json.get("users").and_then(|u| u.as_array()) {
        for u in arr {
            let name = u.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let cred = if proto == "trojan" {
                u.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string()
            } else {
                u.get("uuid")
                    .or_else(|| u.get("id"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            if !cred.is_empty() {
                out.push((name, cred));
            }
        }
    }
    out
}

/// Kredensial pertama (untuk CLI sederhana / config tanpa `users`).
pub fn single_cred(users: &[(String, String)], fallback: &str) -> (String, String) {
    match users.first() {
        Some((n, c)) => (n.clone(), c.clone()),
        None => (String::new(), fallback.to_string()),
    }
}

impl WsInbound {
    pub fn udp_proto(&self) -> UdpProto {
        match self.proto {
            WsProto::Trojan { .. } => UdpProto::Trojan,
            WsProto::Vless { .. } => UdpProto::Vless,
            WsProto::Vmess { .. } => UdpProto::Vmess,
        }
    }
}

/// Jalankan listener WS (satu per inbound). Tidak pernah return kecuali error.
pub async fn run_ws_inbound(inb: WsInbound) -> Result<(), String> {
    let listener = TcpListener::bind(&inb.listen)
        .await
        .map_err(|e| format!("bind ws {}: {e}", inb.listen))?;
    corelog!("[ws] {} listening {} path={}", inb.tag, inb.listen, inb.path);
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                corelog!("[ws] accept {}: {e}", inb.tag);
                continue;
            }
        };
        let inb2 = inb.clone();
        let tag = inb.tag.clone();
        // Batas global: permit diambil sebelum spawn, dilepas saat task selesai.
        let Ok(permit) = conn_sem().clone().try_acquire_owned() else {
            corelog!("[ws] {tag} {peer}: batas koneksi penuh, ditolak");
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_ws(client, inb2, peer).await {
                corelog!("[ws] {tag} {peer}: {e}");
            }
        });
    }
}

async fn handle_ws(
    client: TcpStream,
    inb: WsInbound,
    peer: std::net::SocketAddr,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    corelog!("[ws] {} upgrade mulai", inb.tag);

    let (stream, real_ip) =
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            accept_methods(client, &inb.path, inb.max_early_data, &inb.early_data_header, peer.ip().is_loopback()),
        )
        .await
        .map_err(|_| "handshake ws: timeout".to_string())??;
    let counted = crate::server::stats::Counted::new(stream, inb.counters.clone(), inb.stats.clone());
    handle_stream(counted, inb.proto, inb.tag.clone(), Some(peer), real_ip).await
}

/// Dispatch protokol di atas byte-stream. Dipakai bersama oleh inbound WS dan
/// inbound gRPC (`server/grpc.rs`) — keduanya hanya berbeda cara membungkus
/// byte-stream ke transport.
pub async fn handle_stream<S>(
    stream: S,
    proto: WsProto,
    tag: String,
    peer: Option<std::net::SocketAddr>,
    real_ip: Option<std::net::IpAddr>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static + crate::server::stats::StreamStats,
{
    let mut stream = stream;
    match proto {
        WsProto::Trojan { users } => {
            let (target, cmd, user) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                proto::trojan_handshake(&mut stream, &users).await
            })
            .await
            .map_err(|_| "trojan: handshake timeout".to_string())?
            .map_err(|e| format!("trojan: {e}"))?;
            stream.set_user(&user);
            log_conn(&tag, &user, peer, real_ip);
            if cmd == 0x03 {
                return udp_lane_trojan(stream, &tag).await;
            }
            let tcp = crate::server::outbound::dial_tcp(&tag, &target).await?;
            proto::relay_tcp(stream, tcp, Vec::new()).await.map_err(|e| e.to_string())
        }
        WsProto::Vless { users } => {
            let (target, cmd, _id, user) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                proto::vless_handshake(&mut stream, &users).await
            })
            .await
            .map_err(|_| "vless: handshake timeout".to_string())?
            .map_err(|e| format!("vless: {e}"))?;
            stream.set_user(&user);
            log_conn(&tag, &user, peer, real_ip);
            stream
                .write_all(&proto::vless_response_head())
                .await
                .map_err(|e| e.to_string())?;
            if cmd == 0x02 {
                corelog!("[ws] vless UDP lane target={}", target.as_dial());
                return udp_lane_vless(stream, &tag, Vec::new(), target, false).await;
            }
            if cmd == 0x03 {
                // Mux: xray membungkus UDP (port != 53/443) di dalam stream ini.
                corelog!("[ws] vless MUX lane");
                return mux_lane(stream, &tag, Vec::new()).await;
            }
            // CMD TCP bisa berarti TCP biasa ATAU XUDP (klien WS kita). Coba
            // baca datagram pertama: bila berbentuk XUDP, jalankan lane UDP.
            return vless_tcp_or_xudp(stream, &tag, target).await;
        }
        WsProto::Vmess { users } => {
            let mut ses = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                proto::vmess_handshake(&mut stream, &users).await
            })
            .await
            .map_err(|_| "vmess: handshake timeout".to_string())?
            .map_err(|e| format!("vmess: {e}"))?;
            stream.set_user(&ses.user);
            log_conn(&tag, &ses.user, peer, real_ip);
            let sealed = crate::vmess::seal_response_header(
                &ses.resp_keys,
                &proto::vmess_response_payload(ses.resp_v),
            );
            stream.write_all(&sealed).await.map_err(|e| e.to_string())?;
            let rest = ses.take_rest();
            if ses.command == crate::vmess::CMD_UDP {
                return udp_lane_vmess(stream, &tag, ses, rest).await;
            }
            if ses.command == 0x03 {
                // Mux VMess (xray): target di header kosong, semua ada di frame.
                corelog!("[ws] vmess MUX lane");
                return mux_lane_vmess(stream, &tag, ses, rest).await;
            }
            let tcp = crate::server::outbound::dial_tcp(&tag, &ses.target).await?;
            relay_vmess(stream, tcp, ses, rest).await.map_err(|e| e.to_string())
        }
    }
}

/// Batas global koneksi protokol yang aktif bersamaan (WS + gRPC).
///
/// Sebelumnya tiap koneksi diterima tanpa batas: klien yang membuka ribuan
/// socket dan tidak pernah mengirim handshake memarkir task + FD selamanya
/// (slowloris). 4096 cukup longgar untuk pemakaian nyata (ratusan user).
pub static CONN_SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();

pub fn conn_sem() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    CONN_SEM.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4096)))
}

/// Timeout handshake (baca header pertama). Setelah lane relay jalan tidak
/// dipakai — koneksi panjang memang boleh idle (XUDP/KEEP).
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Batas tujuan berbeda per lane UDP. Datagram membawa tujuan sendiri, jadi
/// tanpa batas ini satu koneksi bisa membuat ribuan socket + task penerima.
/// Mode mux/XUDP yang sah memakai puluhan tujuan (mis. game + voice + DNS).
pub const MAX_UDP_ROUTES: usize = 256;

/// Target egress yang dilarang: agent API (`:3030`), stats (`:8080`), dan
/// alamat/metadata lokal. Cek dilakukan SETELAH resolusi DNS (bukan hanya di
/// teks target) supaya domain yang menunjuk ke loopback ikut tertolak.
///
/// RFC1918 TIDAK diblokir: klien sah boleh mengakses server di LAN. Yang
/// ditutup hanya loopback, link-local (termasuk 169.254.169.254 metadata
/// cloud), unspecified, broadcast, dan multicast.
fn egress_denied(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

/// Resolusi tujuan sekaligus saring alamat terlarang (dipakai TCP & UDP).
async fn resolve_egress(target: &proto::Target) -> Result<std::net::SocketAddr, String> {
    let dst = target.as_dial();
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&dst)
        .await
        .map_err(|e| format!("resolve {dst}: {e}"))?
        .collect();
    addrs
        .into_iter()
        .find(|a| !egress_denied(&a.ip()))
        .ok_or_else(|| format!("target {dst} dilarang (loopback/metadata)"))
}

/// Dial keluar dengan TCP_NODELAY: Nagle menahan paket kecil sampai ~40 ms,
/// yang membuat latensi game/ping terasa lebih lambat dari server lama.
///
/// Alamat yang diresolusi dicek dulu: koneksi ke loopback/link-local ditolak
/// supaya user terautentikasi tidak bisa menjangkau agent API 127.0.0.1:3030,
/// stats 127.0.0.1:8080, atau metadata cloud dari dalam tunnel.
async fn connect_target(target: &proto::Target) -> Result<TcpStream, String> {
    let dst = target.as_dial();
    let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host(&dst).await {
        Ok(it) => it.filter(|a| !egress_denied(&a.ip())).collect(),
        Err(e) => return Err(format!("resolve {dst}: {e}")),
    };
    if addrs.is_empty() {
        return Err(format!("target {dst} dilarang (loopback/metadata)"));
    }
    let mut last = None;
    for a in addrs {
        match TcpStream::connect(a).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => last = Some(format!("connect {a}: {e}")),
        }
    }
    Err(last.unwrap_or_else(|| format!("connect {dst}: gagal")))
}

/// Dial keluar dengan IPv6 DIMATIKAN.
///
/// VPS produksi tidak punya IPv6 global (hanya link-local), dan klien asli
/// sering memilih AAAA lebih dulu — hasilnya `Network is unreachable`. Daripada
/// mencoba lalu gagal (klien menunggu timeout), target IPv6 ditolak cepat
/// dengan pesan `ipv6 nonaktif` supaya klien langsung mencoba jalur IPv4.
async fn connect_target_v4(target: &proto::Target) -> Result<TcpStream, String> {
    if matches!(target.addr, crate::trojan::TargetAddr::IPv6(_)) {
        return Err(format!("ipv6 nonaktif (target {})", target.as_dial()));
    }
    connect_target(target).await
}

/// Catat akses user (dipakai bot untuk deteksi IP online).
fn log_conn(
    tag: &str,
    user: &str,
    peer: Option<std::net::SocketAddr>,
    real_ip: Option<std::net::IpAddr>,
) {
    if let Some(peer) = peer {
        crate::server::access_log::log_access_with_ip(tag, user, peer, real_ip);
    }
}

/// Relay VMess: klien->server didekripsi chunk (req_cipher), server->klien
/// dienkripsi chunk (resp body cipher). `rest` adalah byte body pertama yang
/// sudah terbaca saat parsing header.
async fn relay_vmess<S>(
    stream: S,
    tcp: TcpStream,
    ses: proto::VmessSession,
    rest: Vec<u8>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use crate::vmess::DataCipher;
    let proto::VmessSession { req_cipher, resp_keys, .. } = ses;
    let (mut sr, mut sw) = tokio::io::split(stream);
    let (mut tr, mut tw) = tokio::io::split(tcp);

    // klien -> target: buka chunk VMess
    let up = tokio::spawn(async move {
        let mut cipher: DataCipher = req_cipher;
        let mut pend = rest;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            // Kuras SEMUA chunk utuh dulu (rest bisa memuat dua chunk sekaligus;
            // dulu chunk kedua menunggu read berikutnya dan request macet).
            loop {
                match cipher.open_chunk(&pend) {
                    Ok((plain, consumed)) => {
                        pend.drain(..consumed);
                        if tw.write_all(&plain).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            match sr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pend.extend_from_slice(&buf[..n]),
            }
            // Chunk VMess maksimal ~65 KB; kalau buffer jauh melebihi itu,
            // frame-nya rusak dan `open_chunk` tidak akan pernah berhasil.
            // Tanpa batas ini `pend` tumbuh tanpa henti.
            if pend.len() > 2 * 65535 + 4096 {
                break;
            }
        }
        let _ = tw.shutdown().await;
    });

    // target -> klien: bungkus chunk VMess
    let down = tokio::spawn(async move {
        let mut cipher = resp_keys.body_cipher();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = cipher.seal_chunk(&buf[..n]);
                    if sw.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sw.shutdown().await;
    });

    let _ = up.await;
    let _ = down.await;
    Ok(())
}

/// Terima upgrade WebSocket. Hanya `GET` yang diizinkan oleh tungstenite 0.24
/// (`create_parts` menolak metode lain), jadi untuk metode lain request dibaca
/// dan ditolak dengan 405/200 sesuai konteks.
async fn accept_methods(
    client: TcpStream,
    path_expected: &str,
    max_early_data: usize,
    early_header: &str,
    peer_is_loopback: bool,
) -> Result<(tokio::io::DuplexStream, Option<std::net::IpAddr>), String> {
    // IP klien asli dari haproxy (`option forwardfor` -> X-Forwarded-For).
    // Disimpan di Arc<Mutex> karena callback tungstenite tidak bisa
    // mengembalikan nilai tambahan.
    let real_ip: std::sync::Arc<std::sync::Mutex<Option<std::net::IpAddr>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let early: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let real_ip2 = real_ip.clone();
    let early2 = early.clone();
    let early_header = early_header.to_ascii_lowercase();
    let max_early_data = if max_early_data == 0 { 4096 } else { max_early_data };
    let ws = tokio_tungstenite::accept_hdr_async(
        client,
        move |req: &Request, resp: Response| {
            let seen = req.uri().path().to_string();
            if seen == path_expected || seen.ends_with(path_expected) {
                // Hanya percayai header proxy bila koneksi dari haproxy lokal;
                // port inbound juga terbuka langsung dan header palsu dari sana
                // memalsukan IP di log akses (limit per-IP & daftar online).
                if peer_is_loopback {
                    if let Some(v) = forwarded_ip(req.headers()) {
                        *real_ip2.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
                    }
                }
                // Early data (sing-box/xray): byte awal protokol dikirim
                // base64 di header khusus SEBELUM WebSocket siap. Klien asli
                // (v2rayNG/xray) memakai ini untuk vmess; tanpa dukungan ini
                // mereka gagal di "stream tutup sebelum header".
                if !early_header.is_empty() {
                    if let Some(v) = req.headers().get(&early_header).and_then(|v| v.to_str().ok()) {
                        // Beberapa klien mengirim daftar sub-protokol dipisah koma.
                        let first = v.split(',').next().unwrap_or("").trim();
                        if !first.is_empty() && first != "binary" {
                            if let Some(b) = b64_decode(first, max_early_data) {
                                *early2.lock().unwrap_or_else(|e| e.into_inner()) = b;
                            }
                        }
                    }
                }
                Ok(resp)
            } else {
                Err(tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(404)
                    .body(None)
                    .unwrap())
            }
        },
    )
    .await
    .map_err(|e| format!("upgrade: {e}"))?;
    let ip = *real_ip.lock().unwrap_or_else(|e| e.into_inner());
    let early = early.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok((ws_to_stream(ws, early), ip))
}

/// Decode base64 standar (dengan/ tanpa padding) menjadi byte, maksimal
/// `limit` byte. Dipakai untuk early data WebSocket.
pub fn b64_decode(s: &str, limit: usize) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    // Kapasitas mengikuti BATAS, bukan panjang header: header early-data bisa
    // beberapa MB dan `with_capacity(s.len()*3/4)` langsung memesan sebesar itu
    // walau hasil akhirnya dipotong di `limit`.
    let mut out = Vec::with_capacity(limit.min(s.len() * 3 / 4));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = val(c)?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() >= limit {
                break;
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// IP klien asli dari header proxy: `X-Forwarded-For: 1.2.3.4, 10.0.0.1`
/// (entri pertama) atau `X-Real-IP`. `Forwarded: for=1.2.3.4` juga diterima.
pub fn forwarded_ip(headers: &HeaderMap) -> Option<std::net::IpAddr> {
    let parse = |s: &str| {
        let s = s.trim().trim_matches('"');
        if let Some(inner) = s.strip_prefix('[') {
            return inner.split(']').next().and_then(|x| x.parse().ok());
        }
        // IPv6 polos (banyak titik dua) tidak punya port.
        if s.parse::<std::net::IpAddr>().is_ok() {
            return s.parse().ok();
        }
        // IPv4:port
        s.rsplit_once(':').and_then(|(ip, _)| ip.parse().ok())
    };
    if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = v.split(',').next() {
            if let Some(ip) = parse(first) {
                return Some(ip);
            }
        }
    }
    if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Some(ip) = parse(v) {
            return Some(ip);
        }
    }
    if let Some(v) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        for part in v.split(';') {
            if let Some(val) = part.trim().strip_prefix("for=") {
                if let Some(ip) = parse(val) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Bungkus WebSocketStream menjadi AsyncRead+AsyncWrite (byte stream).
fn ws_to_stream<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    early: Vec<u8>,
) -> tokio::io::DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (mut br, mut bw) = tokio::io::split(b);
    let (mut sink, mut stream) = ws.split();
    // Early data harus dibaca handler SEBELUM byte body WebSocket.
    let early_put = early.clone();
    tokio::spawn(async move {
        if !early_put.is_empty() && bw.write_all(&early_put).await.is_err() {
            return;
        }
        loop {
            match stream.next().await {
                Some(Ok(Message::Binary(data))) => {
                    if bw.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(_)) => {}
                Some(Err(_)) => break,
            }
        }
        let _ = bw.shutdown().await;
    });

    // duplex -> WS (baca dari br, kirim frame)
    tokio::spawn(async move {
        // 64 KB per frame WS: frame lebih besar = lebih sedikit syscall/alloc.
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match br.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sink.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sink.send(Message::Close(None)).await;
    });

    a
}

/// Lane UDP trojan: target dari datagram pertama.
async fn udp_lane_trojan<S>(mut stream: S, tag: &str) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; 65535];
    // Satu read bisa memuat potongan frame atau beberapa datagram sekaligus;
    // simpan di `pend` supaya tidak ada yang hilang.
    let mut pend: Vec<u8> = Vec::new();
    let (target_addr, target_port, first, mut pend) = loop {
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        pend.extend_from_slice(&buf[..n]);
        if let Some((a, p, d, consumed)) = proto::decode_trojan_udp(&pend) {
            pend.drain(..consumed);
            break (a, p, d, pend);
        }
        if pend.len() > 65535 + 32 {
            return Err("trojan udp: frame terlalu besar".into());
        }
    };
    let first = if first.is_empty() { None } else { Some(first) };
    let target = proto::Target { addr: target_addr.clone(), port: target_port };
    // Outbound routing: block menolak, proxy belum mendukung UDP -> direct.
    crate::server::outbound::route_udp(tag, &target)?;
    // Tujuan pertama juga lewat saringan egress (bukan hanya `connect`).
    let first_dst = resolve_egress(&target).await?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(first_dst)
        .await
        .map_err(|e| format!("udp connect {first_dst}: {e}"))?;
    if let Some(first) = first {
        let _ = sock.send(&first).await;
    }
    let sock = std::sync::Arc::new(sock);
    let sock2 = sock.clone();
    let target_addr2 = target_addr.clone();
    let (mut r, mut w) = tokio::io::split(stream);
    let w = std::sync::Arc::new(tokio::sync::Mutex::new(w));
    // target -> klien
    let w_first = w.clone();
    let recv = tokio::spawn(async move {
        let mut b = vec![0u8; 65535];
        loop {
            let n = match sock2.recv(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let payload = proto::encode_trojan_udp(&target_addr2, target_port, &b[..n]);
            if w_first.lock().await.write_all(&payload).await.is_err() {
                break;
            }
        }
    });
    // klien -> target: kirim SEMUA datagram utuh. Trojan membawa tujuan PER
    // datagram, jadi selain tujuan pertama pakai socket sendiri (dulu semua
    // datagram ke host kedua tetap dikirim ke host pertama).
    let mut cb = vec![0u8; 65535];
    let mut routes: std::collections::HashMap<String, std::sync::Arc<UdpSocket>> =
        std::collections::HashMap::new();
    let first_key = format!("{}:{}", proto_key(&target_addr), target_port);
    routes.insert(first_key, sock.clone());
    loop {
        while let Some((a, p, d, consumed)) = proto::decode_trojan_udp(&pend) {
            pend.drain(..consumed);
            let key = format!("{}:{}", proto_key(&a), p);
            if let Some(s) = routes.get(&key) {
                let _ = s.send(&d).await;
                continue;
            }
            // Batas tujuan per lane: tanpa ini klien bisa menyebut ribuan
            // host:port, masing-masing satu socket + task, sampai FD habis.
            if routes.len() >= MAX_UDP_ROUTES {
                corelog!("[ws-trojan-udp] {MAX_UDP_ROUTES} tujuan tercapai, datagram {key} dibuang");
                continue;
            }
            let t = proto::Target { addr: a.clone(), port: p };
            let Ok(dst) = resolve_egress(&t).await else { continue };
            let Ok(s) = UdpSocket::bind("0.0.0.0:0").await else { continue };
            if s.connect(dst).await.is_err() {
                continue;
            }
            let s = std::sync::Arc::new(s);
            routes.insert(key, s.clone());
            // Balasan tujuan tambahan dikirim balik dengan header yang sama.
            let a2 = a.clone();
            let w2 = w.clone();
            let sock_fd = s.clone();
            tokio::spawn(async move {
                let mut b = vec![0u8; 65535];
                loop {
                    let n = match sock_fd.recv(&mut b).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let payload = proto::encode_trojan_udp(&a2, p, &b[..n]);
                    if w2.lock().await.write_all(&payload).await.is_err() {
                        break;
                    }
                }
            });
            let _ = s.send(&d).await;
        }
        match r.read(&mut cb).await {
            Ok(0) | Err(_) => break,
            Ok(n) => pend.extend_from_slice(&cb[..n]),
        }
        if pend.len() > 2 * 65535 {
            // Frame rusak: tidak mungkin satu datagram sebesar ini, dan tanpa
            // batas buffer tumbuh tanpa henti.
            break;
        }
    }
    recv.abort();
    Ok(())
}

/// VLESS CMD=TCP bisa berarti TCP biasa atau lane XUDP (klien WS kita memakai
/// CMD TCP + target per datagram). Baca potongan pertama: bila diawali
/// datagram XUDP dengan tujuan sama dengan header, jalankan
/// lane UDP; selain itu relay TCP biasa.
async fn vless_tcp_or_xudp<S>(
    mut stream: S,
    tag: &str,
    target: proto::Target,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // 64 KB: satu datagram UDP terbesar mungkin datang dalam satu chunk WS,
    // buffer 1 KB akan memotongnya dan salah dikira TCP.
    let mut first = Vec::with_capacity(1024);
    let mut b = [0u8; 65535];
    loop {
        let n = stream.read(&mut b).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        first.extend_from_slice(&b[..n]);
        if let Some((dest, port, _data, _consumed)) = proto::decode_vless_xudp(&first) {
            // Frame XUDP utuh dengan tujuan = header -> lane UDP. Jangan syaratkan
            // satu frame per read: beberapa datagram bisa datang sekaligus.
            if dest == target.addr && port == target.port {
                corelog!("[ws-vless] XUDP target={}", target.as_dial());
                return udp_lane_vless(stream, &tag, first, target, true).await;
            }
        }
        if first.len() >= 2 {
            // bukan XUDP: langsung perlakukan sebagai TCP
            let tcp = crate::server::outbound::dial_tcp(tag, &target).await?;
            return proto::relay_tcp(stream, tcp, first).await.map_err(|e| e.to_string());
        }
    }
}

/// Lane UDP VLESS. `first` = byte yang sudah terbaca sebelum lane mulai.
/// Dua format diterima:
///   - XUDP (klien WS kita): outer LEN2 | ATYP ADDR PORT | LEN2 | DATA
///   - LEN2 | DATA (target dari header handshake, dipakai jalur gRPC)
async fn udp_lane_vless<S>(
    mut stream: S,
    tag: &str,
    first: Vec<u8>,
    target: proto::Target,
    xudp: bool,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    corelog!("[ws-vless-udp] start (target awal {})", target.as_dial());
    // Outbound routing untuk lane UDP: block menolak.
    crate::server::outbound::route_udp(tag, &target)?;
    let socks: std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<UdpSocket>>>> =
        std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    // Task penerima per tujuan: dulu tidak pernah dihentikan, jadi klien yang
    // berganti tujuan terus-menerus membocorkan FD + task.
    let tasks: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let (mut r, mut w) = tokio::io::split(stream);
    let w = std::sync::Arc::new(tokio::sync::Mutex::new(w));
    let mut buf = vec![0u8; 65535];
    let mut pend: Vec<u8> = first;
    // Datagram yang datang lebih dulu dari pembuatan socket tujuan ditahan di
    // sini (HashMap di bawah dikunci saat pembuatan socket). Tanpa ini satu
    // datagram hilang pada paket pertama ke tujuan baru — game menganggap
    // servernya "lag" lalu mengulang/putus.
    let mut pending: std::collections::HashMap<String, Vec<Vec<u8>>> =
        std::collections::HashMap::new();
    loop {
        // Kirim semua datagram lengkap yang ada di buffer.
        loop {
            let parsed = if xudp {
                proto::decode_vless_xudp(&pend)
            } else {
                proto::decode_vless_udp_header(&pend)
                    .map(|(data, c)| (target.addr.clone(), target.port, data, c))
            };
            let Some((dest, port, data, consumed)) = parsed else { break };
            pend.drain(..consumed);
            let key = format!("{}:{}", proto_key(&dest), port);
            let mut m = socks.lock().await;
            if !m.contains_key(&key) && m.len() >= MAX_UDP_ROUTES {
                corelog!("[ws-vless-udp] {MAX_UDP_ROUTES} tujuan tercapai, datagram {key} dibuang");
                drop(m);
                continue;
            }
            // Tujuan UDP juga disaring (loopback/metadata). Socket dibuat di
            // dalam blok ini supaya semua jalur kegagalan kembali ke `None`.
            let sock: Option<std::sync::Arc<UdpSocket>> = match m.get(&key).cloned() {
                Some(s) => Some(s),
                None => {
                    // `pending` untuk key ini harus kosong sebelum socket dibuat;
                    // datagram yang sempat tertahan dikirim setelahnya.
                    let boot: Vec<Vec<u8>> = pending.remove(&key).unwrap_or_default();
                    let t = proto::Target { addr: dest.clone(), port };
                    let made: Result<UdpSocket, String> = async {
                        let dst = resolve_egress(&t).await?;
                        let s0 = UdpSocket::bind("0.0.0.0:0")
                            .await
                            .map_err(|e| format!("bind: {e}"))?;
                        s0.connect(dst).await.map_err(|e| format!("connect {dst}: {e}"))?;
                        Ok(s0)
                    }
                    .await;
                    match made {
                        Err(e) => {
                            corelog!("[ws-vless-udp] {key}: {e}");
                            None
                        }
                        Ok(s0) => {
                            let s = std::sync::Arc::new(s0);
                            m.insert(key.clone(), s.clone());
                            let w2 = w.clone();
                            let dest2 = dest.clone();
                            let s2 = s.clone();
                            // Task dicatat supaya bisa dihentikan saat lane selesai.
                            tasks.lock().unwrap_or_else(|e| e.into_inner()).push(tokio::spawn(async move {
                                let mut b = vec![0u8; 65535];
                                loop {
                                    let n = match s2.recv(&mut b).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    };
                                    let frame = if xudp {
                                        proto::encode_vless_xudp(&dest2, port, &b[..n])
                                    } else {
                                        proto::encode_vless_udp(&b[..n])
                                    };
                                    if w2.lock().await.write_all(&frame).await.is_err() {
                                        break;
                                    }
                                }
                            }));
                            for d in boot {
                                let _ = s.send(&d).await;
                            }
                            Some(s)
                        }
                    }
                }
            };
            match sock {
                Some(s) => {
                    let _ = s.send(&data).await;
                }
                // Pembuatan socket gagal: datagram ditahan dan dicoba lagi pada
                // kesempatan berikutnya, bukan dibuang.
                None => {
                    let q = pending.entry(key).or_default();
                    if q.len() < 64 {
                        q.push(data);
                    }
                }
            }
            drop(m);
        }
        // Baca lebih banyak; buffering di `pend` membuat satu frame utuh.
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                pend.extend_from_slice(&buf[..n]);
            }
        }
        if pend.len() > 2 * 65535 {
            // Frame rusak (panjang inner tidak cocok) tidak akan pernah ter-decode;
            // tanpa batas ini buffer tumbuh tanpa henti.
            break;
        }
    }
    for t in tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        t.abort();
    }
    Ok(())
}

fn proto_key(t: &crate::trojan::TargetAddr) -> String {
    match t {
        crate::trojan::TargetAddr::IPv4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
        crate::trojan::TargetAddr::IPv6(o) => format!("[{}]", std::net::Ipv6Addr::from(*o)),
        crate::trojan::TargetAddr::Domain(d) => d.clone(),
    }
}

/// Satu sesi mux = satu tujuan (dari frame NEW pertama). Sesi UDP dipetakan
/// ke satu UdpSocket; sesi TCP memakai relay dua arah di atas frame stream.
struct MuxSession {
    udp: Option<std::sync::Arc<UdpSocket>>,
    tcp_w: Option<tokio::io::WriteHalf<tokio::net::TcpStream>>,
    down: Option<tokio::task::JoinHandle<()>>,
    /// Aktivitas terakhir; sesi UDP dilepas setelah 90 detik tanpa paket.
    last: Option<std::sync::Arc<tokio::sync::Mutex<std::time::Instant>>>,
}

/// Jalankan lane mux di atas stream VMess: body klien di-dekripsi chunk
/// (`req_cipher`), balasan kita di-seal dengan `resp_keys`.
async fn mux_lane_vmess<S>(
    stream: S,
    tag: &str,
    ses: proto::VmessSession,
    rest: Vec<u8>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use crate::vmess::DataCipher;
    let proto::VmessSession { req_cipher, resp_keys, .. } = ses;
    let (mut sr, mut sw) = tokio::io::split(stream);
    let (plain, plain_peer) = tokio::io::duplex(128 * 1024);
    let (mut pr, mut pw) = tokio::io::split(plain_peer);

    // klien -> mux: buka chunk
    let up = tokio::spawn(async move {
        let mut cipher: DataCipher = req_cipher;
        let mut pend = rest;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            loop {
                match cipher.open_chunk(&pend) {
                    Ok((plain, consumed)) => {
                        pend.drain(..consumed);
                        if pw.write_all(&plain).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            match sr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pend.extend_from_slice(&buf[..n]),
            }
            // Sama seperti relay_vmess: frame chunk > ukuran protokol = rusak.
            if pend.len() > 2 * 65535 + 4096 {
                break;
            }
        }
        let _ = pw.shutdown().await;
    });

    // mux -> klien: bungkus chunk
    let down = tokio::spawn(async move {
        let mut cipher = resp_keys.body_cipher();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match pr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = cipher.seal_chunk(&buf[..n]);
                    if sw.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sw.shutdown().await;
    });

    let r = mux_lane(plain, tag, Vec::new()).await;
    up.abort();
    down.abort();
    r
}

/// Lane MUX (CMD 0x03) — dipakai klien xray/sing-box untuk UDP (port selain
/// 53/443) dan untuk multiplexing TCP. Header mux tidak membawa alamat, jadi
/// tanpa lane ini klien asli ditolak dengan `atyp tak dikenal`.
async fn mux_lane<S>(
    mut stream: S,
    tag: &str,
    first: Vec<u8>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use std::collections::HashMap;
    let (mut r, w) = tokio::io::split(stream);
    let w = std::sync::Arc::new(tokio::sync::Mutex::new(w));
    let mut sessions: HashMap<u16, MuxSession> = HashMap::new();
    let mut pend = first;
    let mut buf = vec![0u8; 65535];
    'outer: loop {
        loop {
            let frame = match proto::decode_mux_frame(&pend) {
                proto::MuxParse::Frame(f) => f,
                proto::MuxParse::NeedMore => break,
                proto::MuxParse::Bad => {
                    corelog!("[ws-mux] framing rusak, lane ditutup");
                    break 'outer;
                }
            };
            let payload = frame
                .data_len
                .map(|l| pend[frame.data_off..frame.data_off + l].to_vec())
                .unwrap_or_default();
            pend.drain(..frame.consumed);

            match frame.status {
                proto::MUX_NEW => {
                    let Some(meta) = frame.meta else {
                        corelog!("[ws-mux] NEW tanpa tujuan");
                        break 'outer;
                    };
                    let sid = frame.session_id;
                    // Batas sesi paralel per lane: tanpa ini klien liar bisa
                    // membuat ribuan socket dan menghabiskan FD.
                    if sessions.len() >= 256 {
                        corelog!("[ws-mux] terlalu banyak sesi, lane ditutup");
                        break 'outer;
                    }
                    if let Some(old) = sessions.remove(&sid) {
                        if let Some(t) = old.down {
                            t.abort();
                        }
                    }
                    if meta.network == 0x02 {
                        let dest = meta.target.as_dial();
                        let dst = match resolve_egress(&meta.target).await {
                            Ok(d) => d,
                            Err(e) => {
                                corelog!("[ws-mux] tolak udp {dest}: {e}");
                                break;
                            }
                        };
                        match UdpSocket::bind("0.0.0.0:0").await {
                            Ok(s0) => {
                                if let Err(e) = s0.connect(dst).await {
                                    corelog!("[ws-mux] udp connect {dest}: {e}");
                                    break;
                                }
                                let sock = std::sync::Arc::new(s0);
                                let w2 = w.clone();
                                let t = meta.target.clone();
                                let s2 = sock.clone();
                                let last = std::sync::Arc::new(tokio::sync::Mutex::new(
                                    std::time::Instant::now(),
                                ));
                                let last2 = last.clone();
                                let done = tokio::spawn(async move {
                                    let mut b = vec![0u8; 65535];
                                    loop {
                                        let n = match tokio::time::timeout(
                                            std::time::Duration::from_secs(120),
                                            s2.recv(&mut b),
                                        )
                                        .await
                                        {
                                            Ok(Ok(0)) | Ok(Err(_)) => break,
                                            Ok(Ok(n)) => n,
                                            Err(_) => {
                                                // Putuskan sesi yang sudah tidak
                                                // dipakai supaya socket tidak
                                                // menggantung selamanya.
                                                if last2.lock().await.elapsed()
                                                    > std::time::Duration::from_secs(90)
                                                {
                                                    break;
                                                }
                                                continue;
                                            }
                                        };
                                        let frame = proto::encode_mux_udp_frame(
                                            sid,
                                            &t.addr,
                                            t.port,
                                            &b[..n],
                                            false,
                                        );
                                        if w2.lock().await.write_all(&frame).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                if !payload.is_empty() {
                                    let _ = sock.send(&payload).await;
                                }
                                sessions.insert(
                                    sid,
                                    MuxSession {
                                        udp: Some(sock),
                                        tcp_w: None,
                                        down: Some(done),
                                        last: Some(last),
                                    },
                                );
                                continue;
                            }
                            Err(e) => {
                                corelog!("[ws-mux] udp bind: {e}");
                                break 'outer;
                            }
                        }
                    }
                    // Sesi TCP di dalam mux.
                    let dest = meta.target.as_dial();
                    match crate::server::outbound::dial_tcp(&tag, &meta.target).await {
                        Ok(tcp) => {
                            let _ = tcp.set_nodelay(true);
                            let (tr, mut tw) = tokio::io::split(tcp);
                            if !payload.is_empty() && tw.write_all(&payload).await.is_err() {
                                break 'outer;
                            }
                            let mut tr = tr;
                            let w2 = w.clone();
                            let t = meta.target.clone();
                            let done = tokio::spawn(async move {
                                let mut b = vec![0u8; 32 * 1024];
                                loop {
                                    let n = match tr.read(&mut b).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    };
                                    let frame = proto::encode_mux_stream_frame(
                                        sid,
                                        &t.addr,
                                        t.port,
                                        &b[..n],
                                    );
                                    if w2.lock().await.write_all(&frame).await.is_err() {
                                        break;
                                    }
                                }
                                // END: klien perlu tahu sesi ini selesai.
                                let end = proto::encode_mux_end(sid);
                                let _ = w2.lock().await.write_all(&end).await;
                            });
                            sessions.insert(
                                sid,
                                MuxSession {
                                    udp: None,
                                    tcp_w: Some(tw),
                                    down: Some(done),
                                    last: None,
                                },
                            );
                        }
                        Err(e) => {
                            corelog!("[ws-mux] tcp connect {dest}: {e}");
                            let end = proto::encode_mux_end_failed(sid);
                            let _ = w.lock().await.write_all(&end).await;
                        }
                    }
                }
                proto::MUX_KEEP | proto::MUX_KEEPALIVE => {
                    let Some(s) = sessions.get_mut(&frame.session_id) else {
                        continue;
                    };
                    if frame.option & proto::MUX_OPT_DATA == 0 {
                        continue;
                    }
                    if let Some(sock) = &s.udp {
                        if let Some(l) = &s.last {
                            *l.lock().await = std::time::Instant::now();
                        }
                        let _ = sock.send(&payload).await;
                    } else if let Some(tw) = &mut s.tcp_w {
                        if tw.write_all(&payload).await.is_err() {
                            break 'outer;
                        }
                    }
                }
                proto::MUX_END => {
                    if let Some(mut s) = sessions.remove(&frame.session_id) {
                        if let Some(t) = s.down.take() {
                            t.abort();
                        }
                        if let Some(tw) = &mut s.tcp_w {
                            let _ = tw.shutdown().await;
                        }
                    }
                }
                _ => {}
            }
        }
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => pend.extend_from_slice(&buf[..n]),
        }
        if pend.len() > 4 * 65535 {
            break;
        }
    }
    for (sid, mut s) in sessions.drain() {
        // Beri tahu klien bahwa sesi ini berakhir supaya tidak menggantung.
        if s.tcp_w.is_some() {
            let _ = w.lock().await.write_all(&proto::encode_mux_end(sid)).await;
        }
        if let Some(t) = s.down.take() {
            t.abort();
        }
        if let Some(tw) = &mut s.tcp_w {
            let _ = tw.shutdown().await;
        }
    }
    Ok(())
}

/// Lane UDP VMess (mode packet): tiap chunk AEAD = satu datagram.
/// Target tetap milik sesi (header), jadi satu lane = satu tujuan. Chunk
/// klien didekripsi dengan `req_cipher`; balasan dienkripsi `resp_keys` body.
async fn udp_lane_vmess<S>(
    mut stream: S,
    tag: &str,
    ses: proto::VmessSession,
    rest: Vec<u8>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use crate::vmess::DataCipher;
    let target = ses.target.clone();
    let port = target.port;
    let dest = target.addr.clone();
    corelog!(
        "[ws-vmess-udp] start target={} option=0x{:02x} security=0x{:02x}",
        target.as_dial(),
        ses.option,
        ses.security
    );

    let first_dst = resolve_egress(&target).await?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(first_dst)
        .await
        .map_err(|e| format!("udp connect {first_dst}: {e}"))?;
    let sock = std::sync::Arc::new(sock);
    let proto::VmessSession { req_cipher, resp_keys, .. } = ses;
    let sock2 = sock.clone();
    let (mut r, mut w) = tokio::io::split(stream);
    let w = std::sync::Arc::new(tokio::sync::Mutex::new(w));

    // target -> klien: satu chunk per datagram
    let down = tokio::spawn(async move {
        let mut cipher = resp_keys.body_cipher();
        let mut b = vec![0u8; 65535];
        loop {
            let n = match sock2.recv(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let frame = cipher.seal_chunk(&b[..n]);
            if w.lock().await.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    // klien -> target
    let mut cipher: DataCipher = req_cipher;
    let mut pend = rest;
    let mut buf = vec![0u8; 65535];
    loop {
        match cipher.open_chunk(&pend) {
            Ok((plain, consumed)) => {
                pend.drain(..consumed);
                let _ = sock.send(&plain).await;
                // Ada chunk lain yang sudah utuh di buffer yang sama: buka
                // sekarang, jangan tunggu read berikutnya (game mengirim
                // beberapa datagram beruntun dalam satu frame WS).
                continue;
            }
            Err(e) if e.starts_with("chunk belum lengkap") => { let _ = e; }
            Err(e) => {
                corelog!("[ws-vmess-udp] chunk: {e}");
                break;
            }
        }
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => pend.extend_from_slice(&buf[..n]),
        }
        if pend.len() > 2 * 65535 {
            break;
        }
    }
    down.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::forwarded_ip;
    use tokio_tungstenite::tungstenite::http::HeaderMap;

    fn hm(v: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, val) in v {
            h.insert(*k, val.parse().unwrap());
        }
        h
    }

    #[test]
    fn forwarded_headers() {
        assert_eq!(forwarded_ip(&hm(&[("x-forwarded-for", "1.2.3.4, 10.0.0.1")])).unwrap().to_string(), "1.2.3.4");
        assert_eq!(forwarded_ip(&hm(&[("x-real-ip", "5.6.7.8")])).unwrap().to_string(), "5.6.7.8");
        assert_eq!(forwarded_ip(&hm(&[("forwarded", "for=9.9.9.9;proto=https")])).unwrap().to_string(), "9.9.9.9");
        assert_eq!(forwarded_ip(&hm(&[("x-forwarded-for", "2001:db8::1")])).unwrap().to_string(), "2001:db8::1");
        assert!(forwarded_ip(&HeaderMap::new()).is_none());
        assert!(forwarded_ip(&hm(&[("x-forwarded-for", "bukan-ip")])).is_none());
    }
}

#[cfg(test)]
mod early_tests {
    use super::b64_decode;

    #[test]
    fn b64_roundtrip() {
        assert_eq!(b64_decode("aGVsbG8=", 100).unwrap(), b"hello");
        assert_eq!(b64_decode("aGVsbG8", 100).unwrap(), b"hello");
        assert_eq!(b64_decode("aGVsbG8=", 3).unwrap(), b"hel");
        assert_eq!(b64_decode("AAEC", 100).unwrap(), vec![0u8, 1, 2]);
        assert!(b64_decode("", 10).is_none());
        assert!(b64_decode("!!!!", 10).is_none());
        // url-safe
        assert_eq!(b64_decode("-_8", 10).unwrap(), vec![0xfb, 0xff]);
    }
}
