//! V2Ray stats API (gRPC) — agar bot kuota di skrip install tetap berfungsi.
//!
//! Skrip memasang `v2ray_api` di 127.0.0.1:8080 dan bot memakai grpcurl ke
//! `v2ray.core.app.stats.command.StatsService` (proto resmi v2ray). Kita
//! implementasikan minimal QueryStats/GetStats/GetSysStats dengan protobuf
//! manual (tanpa prost), plus penghitung byte per inbound.
//!
//! Nama stat mengikuti sing-box/xray:
//!   inbound>>>{tag}>>>traffic>>>uplink   (klien -> server)
//!   inbound>>>{tag}>>>traffic>>>downlink (server -> klien)

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http::{header, HeaderValue, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

use crate::corelog;

/// Penghitung per inbound. Dishare ke semua koneksi inbound tersebut.
#[derive(Default)]
pub struct Counters {
    pub uplink: AtomicU64,
    pub downlink: AtomicU64,
}

impl Counters {
    pub fn add_up(&self, n: usize) {
        self.uplink.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn add_down(&self, n: usize) {
        self.downlink.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Penghitung per user (nama user sing-box = email/nama akun di bot).
/// Bot kuota membaca `user>>>{nama}>>>traffic>>>uplink|downlink` lewat
/// grpcurl, jadi counter ini yang menentukan kuota tetap akurat.
#[derive(Default)]
pub struct UserCounters {
    pub uplink: AtomicU64,
    pub downlink: AtomicU64,
}

impl UserCounters {
    pub fn add_up(&self, n: usize) {
        self.uplink.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn add_down(&self, n: usize) {
        self.downlink.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Bungkus stream: byte masuk/keluar dicatat untuk inbound DAN user, lalu
/// diteruskan ke sink yang sama (supaya total tetap = per-inbound + per-user).
pub struct Counted<S> {
    inner: S,
    counters: Arc<Counters>,
    reg: Registry,
    user: Option<Arc<UserCounters>>,
}

/// Stream yang bisa "diikat" ke satu akun setelah handshake.
pub trait StreamStats {
    fn set_user(&mut self, name: &str);
}

impl<S> Counted<S> {
    pub fn new(inner: S, counters: Arc<Counters>, reg: Registry) -> Self {
        Self { inner, counters, reg, user: None }
    }
}

impl<S> StreamStats for Counted<S> {
    fn set_user(&mut self, name: &str) {
        self.user = user_for(&self.reg, name);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = r {
            let n = buf.filled().len() - before;
            self.counters.add_up(n);
            if let Some(u) = &self.user {
                u.add_up(n);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = r {
            self.counters.add_down(n);
            if let Some(u) = &self.user {
                u.add_down(n);
            }
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Registri statistik: inbound (tag) + user (nama akun).
#[derive(Default)]
pub struct RegistryInner {
    pub inbounds: HashMap<String, Arc<Counters>>,
    pub users: HashMap<String, Arc<UserCounters>>,
}

/// Registry pakai std::sync::Mutex, bukan tokio::Mutex: pendaftaran counter
/// terjadi di tengah handshake, dan `try_lock` yang gagal dulu membuat counter
/// user hilang secara diam-diam (kuota tidak terhitung). Lock ini hanya
/// dipegang sebentar dan tidak pernah melintasi `.await`.
pub type Registry = Arc<std::sync::Mutex<RegistryInner>>;

pub fn new_registry() -> Registry {
    Arc::new(std::sync::Mutex::new(RegistryInner::default()))
}

fn lock_reg(reg: &Registry) -> std::sync::MutexGuard<'_, RegistryInner> {
    reg.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn counter_for(reg: &Registry, tag: &str) -> Arc<Counters> {
    let mut m = lock_reg(reg);
    m.inbounds
        .entry(tag.to_string())
        .or_insert_with(|| Arc::new(Counters::default()))
        .clone()
}

/// Counter user untuk akun (nama = `name` di config sing-box = email bot).
/// `None` bila name kosong (akun tanpa nama tidak bisa dihitung per user).
pub fn user_for(reg: &Registry, name: &str) -> Option<Arc<UserCounters>> {
    if name.is_empty() {
        return None;
    }
    let mut m = lock_reg(reg);
    Some(
        m.users
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(UserCounters::default()))
            .clone(),
    )
}

/// Registri aktif proses ini, supaya agen HTTP (`/api/exec` grpcurl) bisa
/// menjawab QueryStats tanpa biner grpcurl.
static ACTIVE: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();

/// Daftarkan registry proses (dipanggil sekali dari main).
pub fn set_active(reg: Registry) {
    let _ = ACTIVE.set(reg);
}

/// QueryStats langsung: (nama, nilai) yang cocok dengan pola.
pub async fn query(pattern: String, reset: bool) -> Vec<(String, u64)> {
    // Reset pola kosong = hapus semua counter; tidak pernah dipakai panel.
    let reset = reset && !pattern.is_empty();
    let Some(reg) = ACTIVE.get() else {
        return Vec::new();
    };
    let m = lock_reg(&reg);
    let mut out = Vec::new();
    let want = |name: &str| pattern.is_empty() || name.contains(&pattern);
    for (tag, c) in m.inbounds.iter() {
        for (dir, atom) in [("uplink", &c.uplink), ("downlink", &c.downlink)] {
            let name = format!("inbound>>>{tag}>>>traffic>>>{dir}");
            if want(&name) {
                let v = if reset { atom.swap(0, Ordering::Relaxed) } else { atom.load(Ordering::Relaxed) };
                out.push((name, v));
            }
        }
    }
    for (user, c) in m.users.iter() {
        for (dir, atom) in [("uplink", &c.uplink), ("downlink", &c.downlink)] {
            let name = format!("user>>>{user}>>>traffic>>>{dir}");
            if want(&name) {
                let v = if reset { atom.swap(0, Ordering::Relaxed) } else { atom.load(Ordering::Relaxed) };
                out.push((name, v));
            }
        }
    }
    out
}

/// Jalankan server stats di alamat `listen` (mis. 127.0.0.1:8080).
pub async fn run_stats_api(listen: String, reg: Registry) -> Result<(), String> {
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind stats {listen}: {e}"))?;
    corelog!("[stats] listening {listen}");
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let reg = reg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(client, reg).await {
                corelog!("[stats] {peer}: {e}");
            }
        });
    }
}

async fn handle_conn(client: tokio::net::TcpStream, reg: Registry) -> Result<(), String> {    let mut conn = h2::server::handshake(client)
        .await
        .map_err(|e| format!("h2: {e}"))?;
    while let Some(req) = conn.accept().await {
        let (request, respond) = req.map_err(|e| e.to_string())?;
        let reg = reg.clone();
        tokio::spawn(async move {
            let _ = serve(request, respond, reg).await;
        });
    }
    Ok(())
}

async fn serve(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    reg: Registry,
) -> Result<(), String> {
    let path = request.uri().path().to_string();
    let mut body = request.into_body();
    let mut req = Vec::new();
    // Batas ukuran: permintaan StatsService selalu kecil; tanpa batas ini
    // endpoint bisa dipakai menghabiskan memori (tidak ada auth di port stats).
    const MAX_MSG: usize = 1 << 20;
    while let Some(chunk) = body.data().await {
        let b = chunk.map_err(|e| e.to_string())?;
        let _ = body.flow_control().release_capacity(b.len());
        if req.len() + b.len() > MAX_MSG {
            return Err("permintaan stats terlalu besar".into());
        }
        req.extend_from_slice(&b);
    }
    // Satu pesan gRPC: flag(1) + len(4 BE) + protobuf.
    let msg = if req.len() >= 5 {
        let len = u32::from_be_bytes([req[1], req[2], req[3], req[4]]) as usize;
        req.get(5..5 + len).unwrap_or(&[]).to_vec()
    } else {
        Vec::new()
    };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
        .body(())
        .map_err(|e| e.to_string())?;
    let mut tx = respond.send_response(resp, false).map_err(|e| e.to_string())?;

    let payload = match path.rsplit('/').next().unwrap_or("") {
        "QueryStats" => {
            let (pattern, mut reset) = parse_query(&msg);
            // Port stats tidak ber-auth. `reset` dengan pola kosong menghapus
            // SEMUA counter user — siapa pun di mesin ini bisa menghapus kuota
            // pemakaian. Panel selalu mengirim pola "user>>>NAME...", jadi
            // reset pola-kosong ditolak.
            if reset && pattern.is_empty() {
                reset = false;
            }
            let mut out = Vec::new();
            let m = lock_reg(&reg);
            let want = |name: &str| -> bool {
                if pattern.is_empty() {
                    return true;
                }
                name.contains(&pattern)
            };
            for (tag, c) in m.inbounds.iter() {
                for (dir, atom) in [("uplink", &c.uplink), ("downlink", &c.downlink)] {
                    let name = format!("inbound>>>{tag}>>>traffic>>>{dir}");
                    if !want(&name) {
                        continue;
                    }
                    let v = if reset { atom.swap(0, Ordering::Relaxed) } else { atom.load(Ordering::Relaxed) };
                    push_stat(&mut out, &name, v);
                }
            }
            // user>>>{name}>>>traffic>>>... — inilah yang dibaca bot untuk kuota.
            for (user, c) in m.users.iter() {
                for (dir, atom) in [("uplink", &c.uplink), ("downlink", &c.downlink)] {
                    let name = format!("user>>>{user}>>>traffic>>>{dir}");
                    if !want(&name) {
                        continue;
                    }
                    let v = if reset { atom.swap(0, Ordering::Relaxed) } else { atom.load(Ordering::Relaxed) };
                    push_stat(&mut out, &name, v);
                }
            }
            out
        }
        "GetStats" => {
            let name = parse_first_string(&msg);
            // Nama kosong tidak menunjuk counter; reset tetap dihormati hanya
            // untuk nama yang benar-benar menyebut user/inbound (lihat QueryStats).
            let reset = parse_bool_field(&msg, 2);
            let m = lock_reg(&reg);
            let mut v = 0u64;
            if let Some(rest) = name.strip_prefix("inbound>>>") {
                if let Some((tag, tail)) = rest.split_once(">>>") {
                    if let Some(c) = m.inbounds.get(tag) {
                        if tail.contains("uplink") {
                            v = if reset { c.uplink.swap(0, Ordering::Relaxed) } else { c.uplink.load(Ordering::Relaxed) };
                        } else if tail.contains("downlink") {
                            v = if reset { c.downlink.swap(0, Ordering::Relaxed) } else { c.downlink.load(Ordering::Relaxed) };
                        }
                    }
                }
            } else if let Some(rest) = name.strip_prefix("user>>>") {
                if let Some((user, tail)) = rest.split_once(">>>") {
                    if let Some(c) = m.users.get(user) {
                        if tail.contains("uplink") {
                            v = if reset { c.uplink.swap(0, Ordering::Relaxed) } else { c.uplink.load(Ordering::Relaxed) };
                        } else if tail.contains("downlink") {
                            v = if reset { c.downlink.swap(0, Ordering::Relaxed) } else { c.downlink.load(Ordering::Relaxed) };
                        }
                    }
                }
            }
            let mut inner = Vec::new();
            inner.push(0x0A); // Stat stat = 1
            let s = stat(&name, v);
            push_varint(&mut inner, s.len() as u64);
            inner.extend_from_slice(&s);
            inner
        }
        "GetSysStats" => {
            // Nomor sampah yang masuk akal: uptime + alokasi.
            let mut out = Vec::new();
            push_field(&mut out, 3, 1024 * 1024); // Alloc
            push_field(&mut out, 4, 1024 * 1024); // TotalAlloc
            push_field(&mut out, 9, 0); // PauseTotalNs
            push_field(&mut out, 10, 1); // Uptime
            out
        }
        other => {
            // Header sudah terkirim: tutup stream dengan grpc-status 12
            // (UNIMPLEMENTED), bukan reset tanpa status.
            corelog!("[stats] method tak dikenal: {path} ({other})");
            let mut t = http::HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("12"));
            t.insert("grpc-message", HeaderValue::from_static("unimplemented"));
            let _ = tx.send_trailers(t);
            return Ok(());
        }
    };

    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    let _ = tx.send_data(Bytes::from(frame), false);
    let mut t = http::HeaderMap::new();
    t.insert("grpc-status", HeaderValue::from_static("0"));
    let _ = tx.send_trailers(t);
    Ok(())
}

/// Bungkus satu Stat sebagai elemen repeated (field 1, wire 2).
fn push_stat(out: &mut Vec<u8>, name: &str, value: u64) {
    let s = stat(name, value);
    out.push(0x0A);
    push_varint(out, s.len() as u64);
    out.extend_from_slice(&s);
}

/// protobuf: Stat { name=1 string, value=2 int64 }
fn stat(name: &str, value: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 12);
    v.push(0x0A);
    push_varint(&mut v, name.len() as u64);
    v.extend_from_slice(name.as_bytes());
    if value != 0 {
        v.push(0x10);
        push_varint(&mut v, value);
    }
    v
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v > 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_field(out: &mut Vec<u8>, field: u8, v: u64) {
    out.push((field << 3) | 0);
    push_varint(out, v);
}

/// Ambil string field 1 (pattern/nama) dari protobuf.
fn parse_first_string(buf: &[u8]) -> String {
    let mut i = 0usize;
    while i < buf.len() {
        let key = buf[i];
        i += 1;
        let field = key >> 3;
        let wire = key & 7;
        match wire {
            0 => {
                let mut v = 0u64;
                let mut shift = 0;
                while i < buf.len() {
                    let b = buf[i];
                    i += 1;
                    v |= ((b & 0x7F) as u64) << shift;
                    shift += 7;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                if field == 2 {
                    // bool reset — tidak dipakai di sini
                }
                let _ = v;
            }
            2 => {
                let mut len = 0usize;
                let mut shift = 0;
                while i < buf.len() && shift < 32 {
                    let b = buf[i];
                    i += 1;
                    len |= ((b & 0x7F) as usize) << shift;
                    shift += 7;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                // Payload terpotong = pola tidak valid; JANGAN dianggap pola
                // kosong, karena pola kosong berarti "reset semua counter".
                let end = match i.checked_add(len) {
                    Some(e) if e <= buf.len() => e,
                    _ => return String::new(),
                };
                if field == 1 {
                    return String::from_utf8_lossy(&buf[i..end]).into_owned();
                }
                i = end;
            }
            _ => break,
        }
    }
    String::new()
}

fn parse_bool_field(buf: &[u8], want: u8) -> bool {
    let mut i = 0usize;
    while i < buf.len() {
        let key = buf[i];
        i += 1;
        let field = key >> 3;
        let wire = key & 7;
        if wire == 0 {
            let mut v = 0u64;
            let mut shift = 0;
            while i < buf.len() {
                let b = buf[i];
                i += 1;
                v |= ((b & 0x7F) as u64) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
            if field == want {
                return v != 0;
            }
        } else if wire == 2 {
            let mut len = 0usize;
            let mut shift = 0;
            while i < buf.len() && shift < 32 {
                let b = buf[i];
                i += 1;
                len |= ((b & 0x7F) as usize) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
            i += len;
        } else {
            break;
        }
    }
    false
}

fn parse_query(buf: &[u8]) -> (String, bool) {
    (parse_first_string(buf), parse_bool_field(buf, 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_encoding() {
        let s = stat("inbound>>>x>>>traffic>>>uplink", 42);
        assert_eq!(s[0], 0x0A);
        assert_eq!(s[1], 30);
        assert_eq!(&s[2..32], b"inbound>>>x>>>traffic>>>uplink");
        assert_eq!(s[32], 0x10);
        assert_eq!(s[33], 42);
    }

    #[test]
    fn parse_request() {
        let mut b = vec![0x0A, 3];
        b.extend_from_slice(b"abc");
        b.push(0x10);
        b.push(1);
        assert_eq!(parse_query(&b), ("abc".to_string(), true));
        assert_eq!(parse_first_string(&b), "abc");
    }
}
