//! UDP ASSOCIATE (RFC 1928) + framing datagram per protokol tunnel.
//!
//! Alur:
//!   1. socks5 menerima CMD=0x03, bind UDP socket lokal, balas alamat relay,
//!      lalu relay datagram sampai koneksi kontrol TCP ditutup.
//!   2. Datagram klien berformat RSV(2)+FRAG(1)+ATYP+ADDR+PORT+DATA.
//!      FRAG != 0 dibuang (fragmentasi tidak didukung xray juga).
//!   3. Per tujuan dibuat satu "lane" = satu koneksi tunnel:
//!      - trojan: header CMD=0x03; datagram = ATYP+ADDR+PORT+LEN2+CRLF+DATA
//!      - vless : header CMD=0x02; datagram = LEN2+DATA (alamat ada di header)
//!      - vmess : header cmd=0x02; datagram = satu chunk AEAD
//!
//! Balasan server dibungkus ulang jadi datagram socks5 dan dikirim ke klien.
//! Lane yang menganggur `IDLE_TIMEOUT` ditutup.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::corelog;
use crate::socks5::Proto;
use crate::tls_dial::{self, WsStream};
use crate::trojan::{TargetAddr, CMD_UDP};
use crate::vless::CMD_UDP as VLESS_CMD_UDP;

/// Batas jumlah lane aktif per asosiasi (jaga memori).
const MAX_LANES: usize = 64;
/// Lane menganggur selama ini ditutup (mode normal).
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Mode Game: lobby/loading game bisa diam beberapa menit; jangan putus.
const IDLE_TIMEOUT_GAME: Duration = Duration::from_secs(180);
/// Ukuran buffer datagram (batas IP 64 KiB).
const MAX_DGRAM: usize = 65_535;

/// Parameter tunnel untuk lane UDP.
#[derive(Clone)]
pub struct UdpCfg {
    pub proto: Proto,
    pub secret: String,
    pub sni: String,
    pub tls_port: u16,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub allow_insecure: bool,
    pub proxy: crate::proxy::Proxy,
    /// Khusus VLESS: klasik (header handshake dengan CMD UDP) atau xray modern
    /// (CMD TCP + datagram LEN2 | ATYP ADDR PORT LEN2 DATA). Lihat catatan di udp.rs.
    pub vless_xudp: bool,
    /// Mode Game: idle timeout UDP lebih panjang (180 s) agar lobby tidak putus.
    pub game_mode: bool,
    /// Game: antrean lane lebih dalam + lebih banyak lane paralel.
    pub lane_queue: usize,
    /// VMess: byte security body dari profil (`scy`).
    pub vmess_security: u8,
}

/// Kunci lane: alamat tujuan (teks) + port. `TargetAddr` tidak implement
/// Display/Hash pada teks domain, jadi disimpan sebagai string.
type LaneKey = (String, u16);

fn key_of(dest: &TargetAddr, port: u16) -> LaneKey {
    let host = match dest {
        TargetAddr::IPv4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
        TargetAddr::IPv6(o) => format!("[{}]", std::net::Ipv6Addr::from(*o)),
        TargetAddr::Domain(d) => d.clone(),
    };
    (host, port)
}

type Lanes = Arc<tokio::sync::Mutex<HashMap<LaneKey, mpsc::Sender<Dgram>>>>;

/// Datagram keluar: (tujuan, port, payload).
pub(crate) type Dgram = (TargetAddr, u16, Vec<u8>);

/// Apakah protokol ini membawa alamat tujuan PER datagram sehingga satu lane
/// bisa melayani semua tujuan (hemat handshake TLS+WS)?
/// - Trojan: frame tiap datagram berisi ATYP+ADDR+PORT (dan server mendukung
///   hingga MAX_UDP_ROUTES tujuan per lane).
/// - Trojan gRPC: framing sama di atas stream gRPC.
/// - VLESS XUDP: datagram LEN2 | ATYP ADDR PORT LEN2 | DATA.
/// VMess dan VLESS klasik mengikat tujuan di header handshake -> tetap satu
/// lane per tujuan.
fn supports_shared_lane(cfg: &UdpCfg) -> bool {
    matches!(cfg.proto, Proto::Trojan | Proto::TrojanGrpc)
        || (cfg.proto == Proto::Vless && cfg.vless_xudp)
}

/// Tangani satu asosiasi UDP. `ctrl` = koneksi TCP socks5 setelah request.
pub async fn handle_associate(
    mut ctrl: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    cfg: UdpCfg,
) -> io::Result<()> {
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let local = relay.local_addr()?;

    // balas alamat relay: VER REP RSV ATYP BND.ADDR BND.PORT
    let mut reply = vec![0x05, 0x00, 0x00];
    match local.ip() {
        std::net::IpAddr::V4(ip) => {
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&local.port().to_be_bytes());
    ctrl.write_all(&reply).await?;
    corelog!("[udp] asosiasi aktif, relay {local}");

    // Koneksi kontrol hanya penanda hidup (RFC 1928 §7).
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let ctrl_task = tokio::spawn(async move {
        let mut b = [0u8; 64];
        loop {
            match ctrl.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = stop_tx.send(()).await;
    });

    let lanes: Lanes = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    let mut buf = vec![0u8; MAX_DGRAM];
    loop {
        tokio::select! {
            _ = stop_rx.recv() => break,
            r = relay.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    Err(e) => { corelog!("[udp] recv: {e}"); break; }
                };
                if client_addr.lock().await.is_none() {
                    *client_addr.lock().await = Some(from);
                    corelog!("[udp] klien {from}");
                }
                let Some((dest, port, payload)) = parse_socks_udp(&buf[..n]) else {
                    corelog!("[udp] datagram rusak ({n} byte) — dibuang");
                    continue;
                };
                let shared = supports_shared_lane(&cfg);
                let key = if shared {
                    ("*".to_string(), 0u16)
                } else {
                    key_of(&dest, port)
                };
                let tx = {
                    let mut m = lanes.lock().await;
                    let max_lanes = if cfg.game_mode { MAX_LANES + 32 } else { MAX_LANES };
                    match m.get(&key) {
                        Some(tx) => tx.clone(),
                        // Lane bersama selalu dihitung satu slot; kalau penuh,
                        // buang paket seperti sebelumnya.
                        None if m.len() >= max_lanes => {
                            corelog!("[udp] lane penuh ({max_lanes}) — paket dibuang");
                            continue;
                        }
                        None => {
                            let (tx, rx) = mpsc::channel::<Dgram>(cfg.lane_queue.max(16));
                            m.insert(key.clone(), tx.clone());
                            let cfg = cfg.clone();
                            let relay = relay.clone();
                            let client_addr = client_addr.clone();
                            let lanes2 = lanes.clone();
                            let key2 = key.clone();
                            let dest0 = dest.clone();
                            tokio::spawn(async move {
                                let r = if matches!(
                                    cfg.proto,
                                    Proto::TrojanGrpc | Proto::VlessGrpc | Proto::VmessGrpc
                                ) {
                                    crate::udp_grpc::run_lane(
                                        cfg.proto, cfg.secret.clone(), cfg.sni.clone(),
                                        cfg.tls_port, cfg.ws_path.clone(), cfg.ws_host.clone(),
                                        cfg.allow_insecure, cfg.proxy.clone(), relay, client_addr, dest0, port, rx,
                                    )
                                    .await
                                } else {
                                    run_lane(cfg, dest0, port, rx, relay, client_addr).await
                                };
                                if let Err(e) = r {
                                    corelog!("[udp] lane {}:{} tutup: {e}", key2.0, key2.1);
                                }
                                lanes2.lock().await.remove(&key2);
                            });
                            tx
                        }
                    }
                };
                if tx.try_send((dest, port, payload)).is_err() {
                    corelog!("[udp] antrean lane penuh — paket dibuang");
                }
            }
        }
    }

    ctrl_task.abort();
    corelog!("[udp] asosiasi selesai");
    Ok(())
}

/// Parse datagram socks5 UDP: RSV(2) FRAG(1) ATYP ADDR PORT DATA.
fn parse_socks_udp(d: &[u8]) -> Option<(TargetAddr, u16, Vec<u8>)> {
    if d.len() < 4 || d[0] != 0 || d[1] != 0 || d[2] != 0 {
        return None;
    }
    let mut i = 4;
    let dest = match d[3] {
        0x01 => {
            let o = d.get(i..i + 4)?;
            i += 4;
            TargetAddr::IPv4([o[0], o[1], o[2], o[3]])
        }
        0x03 => {
            let l = *d.get(i)? as usize;
            i += 1;
            let s = d.get(i..i + l)?;
            i += l;
            TargetAddr::Domain(String::from_utf8_lossy(s).into_owned())
        }
        0x04 => return None, // IPv6 belum didukung
        _ => return None,
    };
    let p = d.get(i..i + 2)?;
    i += 2;
    let port = u16::from_be_bytes([p[0], p[1]]);
    Some((dest, port, d.get(i..)?.to_vec()))
}

/// Bangun datagram socks5 UDP untuk klien.
fn build_socks_udp(dest: &TargetAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 22);
    v.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG
    dest.push_addr(&mut v);
    v.extend_from_slice(&port.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Satu lane: buka tunnel ke `dest:port`, kirim datagram, teruskan balasan.
async fn run_lane(
    cfg: UdpCfg,
    dest: TargetAddr,
    port: u16,
    mut rx: mpsc::Receiver<Dgram>,
    relay: Arc<UdpSocket>,
    client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>>,
) -> Result<(), String> {
    let (real, bug) = tls_dial::resolve(&cfg.sni);
    let conn = crate::conns::ConnHandleRef::new(crate::conns::open(
        &crate::socks5::target_host_string(&dest),
        port,
        crate::conns::Proto::Udp,
    ));
    let mut ws: WsStream = match cfg.proto {
        Proto::Trojan => {
            // Header handshake memakai tujuan pertama; server trojan lalu
            // melayani tujuan per datagram (sampai MAX_UDP_ROUTES).
            tls_dial::connect_trojan_ws(
                &real, &bug, cfg.tls_port, &cfg.ws_path, cfg.ws_host.as_deref(),
                &cfg.secret, &dest, port, cfg.allow_insecure, CMD_UDP, &cfg.proxy,
            )
            .await?
        }
        Proto::Vless => {
            if cfg.vless_xudp {
                return run_vless_xudp_lane(&real, &bug, &cfg, dest, port, rx, relay, client_addr).await;
            }
            tls_dial::connect_vless_ws(
                &real, &bug, cfg.tls_port, &cfg.ws_path, cfg.ws_host.as_deref(),
                &cfg.secret, &dest, port, cfg.allow_insecure, VLESS_CMD_UDP, &cfg.proxy,
            )
            .await?
        }
        Proto::Vmess => {
            let (ws, mut up, resp) = tls_dial::connect_vmess_ws_sec(
                &real, &bug, cfg.tls_port, &cfg.ws_path, cfg.ws_host.as_deref(),
                &cfg.secret, &dest, port, cfg.allow_insecure, 0x02, cfg.vmess_security,
                &cfg.proxy,
            )
            .await?;
            return run_vmess_lane(ws, &mut up, resp, port, rx, relay, client_addr, dest, cfg.game_mode).await;
        }
        _ => return Err("grpc UDP belum didukung".into()),
    };

    let mut down: Vec<u8> = Vec::with_capacity(4096);
    // VLESS: respons dimulai VER(1)+ADDON_LEN(1)+[addon] sebelum datagram pertama.
    let mut vless_skip = if cfg.proto == Proto::Vless { Some((0u8, 0usize)) } else { None };
    // (state, sisa addon) — state 0 = buang VER, 1 = buang ADDON_LEN, 2 = buang addon

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some((d_dest, d_port, payload)) = maybe else { return Ok(()) };
                conn.add_up(payload.len() as u64);
                let frame = match cfg.proto {
                    Proto::Trojan => trojan_frame(&d_dest, d_port, &payload),
                    Proto::Vless => vless_frame(&payload),
                    _ => return Ok(()),
                };
                if ws.send(Message::Binary(frame)).await.is_err() {
                    return Err("kirim gagal".into());
                }
            }
            msg = tokio::time::timeout(if cfg.game_mode { IDLE_TIMEOUT_GAME } else { IDLE_TIMEOUT }, ws.next()) => {
                match msg {
                    Err(_) => {
                        let _ = ws.send(Message::Close(None)).await;
                        return Ok(());
                    }
                    Ok(None) => return Ok(()),
                    Ok(Some(Err(e))) => return Err(e.to_string()),
                    Ok(Some(Ok(Message::Binary(b)))) => {
                        down.extend_from_slice(&b);
                        let mut out: Vec<(TargetAddr, u16, Vec<u8>)> = Vec::new();
                        match cfg.proto {
                            Proto::Trojan => {
                                if !drain_trojan(&mut down, &mut out) {
                                    return Err("frame balasan rusak".into());
                                }
                            }
                            Proto::Vless => {
                                // buang header respons sekali (VER, ADDON_LEN, addon)
                                while let Some((state, mut need)) = vless_skip {
                                    if down.is_empty() { break; }
                                    match state {
                                        0 => { down.remove(0); vless_skip = Some((1, 0)); }
                                        1 => {
                                            let n = down.remove(0) as usize;
                                            vless_skip = Some((2, n));
                                            if n == 0 { vless_skip = None; }
                                        }
                                        _ => {
                                            let take = need.min(down.len());
                                            down.drain(..take);
                                            need -= take;
                                            vless_skip = if need == 0 { None } else { Some((2, need)) };
                                        }
                                    }
                                }
                                drain_vless(&mut down, &dest, port, &mut out);
                            }
                            _ => {}
                        }
                        let dbytes: usize = out.iter().map(|(_, _, d)| d.len()).sum();
                        conn.add_down(dbytes as u64);
                        send_out(&relay, &client_addr, out).await;
                    }
                    Ok(Some(Ok(Message::Close(_)))) => return Ok(()),
                    Ok(Some(Ok(_))) => {}
                }
            }
        }
    }
}

/// Kirim datagram hasil dekode ke klien.
async fn send_out(
    relay: &UdpSocket,
    client_addr: &tokio::sync::Mutex<Option<SocketAddr>>,
    out: Vec<(TargetAddr, u16, Vec<u8>)>,
) {
    if out.is_empty() {
        return;
    }
    let ca = *client_addr.lock().await;
    if let Some(ca) = ca {
        for (d, p, data) in out {
            let dg = build_socks_udp(&d, p, &data);
            let _ = relay.send_to(&dg, ca).await;
        }
    }
}

/// Datagram trojan: ATYP+ADDR+PORT+LEN2+CRLF+DATA.
fn trojan_frame(dest: &TargetAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 16);
    dest.push_addr(&mut v);
    v.extend_from_slice(&port.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(payload);
    v
}

/// Datagram vless: LEN2+DATA (alamat hanya di header tunnel).
fn vless_frame(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 2);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Ambil semua datagram trojan lengkap. `false` = format rusak.
fn drain_trojan(buf: &mut Vec<u8>, out: &mut Vec<(TargetAddr, u16, Vec<u8>)>) -> bool {
    loop {
        let Some(&atyp) = buf.first() else { return true };
        let mut i = 1;
        let dest = match atyp {
            0x01 => {
                let Some(o) = buf.get(i..i + 4) else { return true };
                i += 4;
                TargetAddr::IPv4([o[0], o[1], o[2], o[3]])
            }
            0x03 => {
                let Some(&l) = buf.get(i) else { return true };
                let l = l as usize;
                i += 1;
                let Some(s) = buf.get(i..i + l) else { return true };
                i += l;
                TargetAddr::Domain(String::from_utf8_lossy(s).into_owned())
            }
            _ => {
                corelog!("[udp] atyp balasan tak dikenal: {atyp}");
                buf.clear();
                return false;
            }
        };
        let Some(p) = buf.get(i..i + 2) else { return true };
        let port = u16::from_be_bytes([p[0], p[1]]);
        i += 2;
        let Some(l) = buf.get(i..i + 2) else { return true };
        let len = u16::from_be_bytes([l[0], l[1]]) as usize;
        i += 2;
        if buf.get(i..i + 2) != Some(&b"\r\n"[..]) {
            corelog!("[udp] CRLF balasan tidak ada");
            buf.clear();
            return false;
        }
        i += 2;
        let Some(data) = buf.get(i..i + len) else { return true };
        let data = data.to_vec();
        i += len;
        buf.drain(..i);
        out.push((dest, port, data));
    }
}

/// Ambil semua datagram vless lengkap (LEN2+DATA). Alamat balik = tujuan lane.
fn drain_vless(
    buf: &mut Vec<u8>,
    dest: &TargetAddr,
    port: u16,
    out: &mut Vec<(TargetAddr, u16, Vec<u8>)>,
) {
    loop {
        if buf.len() < 2 {
            return;
        }
        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if buf.len() < 2 + len {
            return;
        }
        let data = buf[2..2 + len].to_vec();
        buf.drain(..2 + len);
        out.push((dest.clone(), port, data));
    }
}

/// Lane vmess: datagram = satu chunk AEAD (mode packet).
#[allow(clippy::too_many_arguments)]
async fn run_vmess_lane(
    mut ws: WsStream,
    up: &mut crate::vmess::DataCipher,
    resp: crate::vmess::RespKeys,
    port: u16,
    mut rx: mpsc::Receiver<Dgram>,
    relay: Arc<UdpSocket>,
    client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>>,
    dest: TargetAddr,
    game_mode: bool,
) -> Result<(), String> {
    let conn = crate::conns::ConnHandleRef::new(crate::conns::open(
        &crate::socks5::target_host_string(&dest),
        port,
        crate::conns::Proto::Udp,
    ));
    let mut down_cipher = resp.body_cipher();
    let mut down: Vec<u8> = Vec::with_capacity(4096);
    let mut state = 0u8; // 0 = tunggu header respons AEAD
    let mut vbuf: Vec<u8> = Vec::with_capacity(4096);
    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some((_d, _p, payload)) = maybe else { return Ok(()) };
                conn.add_up(payload.len() as u64);
                let frame = up.seal_chunk(&payload);
                if ws.send(Message::Binary(frame)).await.is_err() {
                    return Err("kirim gagal".into());
                }
            }
            msg = tokio::time::timeout(if game_mode { IDLE_TIMEOUT_GAME } else { IDLE_TIMEOUT }, ws.next()) => {
                match msg {
                    Err(_) => {
                        let _ = ws.send(Message::Close(None)).await;
                        return Ok(());
                    }
                    Ok(None) => return Ok(()),
                    Ok(Some(Err(e))) => return Err(e.to_string()),
                    Ok(Some(Ok(Message::Binary(b)))) => {
                        down.extend_from_slice(&b);
                        if state == 0 {
                            vbuf.extend_from_slice(&b);
                            if vbuf.len() < 18 { continue; }
                            let len_plain = match crate::vmess::gcm_open_pub(
                                &resp.len_key, &resp.len_iv, &[], &vbuf[..18]) {
                                Ok(p) => p,
                                Err(e) => { corelog!("[udp-vm] header resp: {e}"); return Err(format!("header resp: {e}")); }
                            };
                            let hdr_total = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                            let hdr_wire = hdr_total + 16;
                            if vbuf.len() < 18 + hdr_wire { continue; }
                            crate::vmess::gcm_open_pub(
                                &resp.payload_key, &resp.payload_iv, &[], &vbuf[18..18 + hdr_wire])
                                .map_err(|e| { corelog!("[udp-vm] payload resp: {e}"); e })?;
                            vbuf.drain(..18 + hdr_wire);
                            // Buang dari `down` juga (buffer ini yang dibaca cipher body).
                            down.drain(..18 + hdr_wire);
                            corelog!("[udp-vm] header respons dibuang ({} byte), sisa {} byte", 18+hdr_wire, down.len());
                            state = 1;
                            if down.len() < 2 { continue; }
                        }
                        // mode packet: tiap chunk = satu datagram
                        let mut out = Vec::new();
                        loop {
                            match down_cipher.open_chunk(&down) {
                                Ok((p, used)) => {
                                    down.drain(..used);
                                    conn.add_down(p.len() as u64);
                                    out.push((dest.clone(), port, p));
                                    if down.len() < 2 { break; }
                                }
                                Err(e) if e.starts_with("chunk belum lengkap") => break,
                                Err(e) => return Err(format!("chunk resp: {e}")),
                            }
                        }
                        send_out(&relay, &client_addr, out).await;
                    }
                    Ok(Some(Ok(Message::Close(_)))) => return Ok(()),
                    Ok(Some(Ok(_))) => {}
                }
            }
        }
    }
}

// --- Pembungkus publik untuk lane gRPC (udp_grpc.rs) ---
pub(crate) fn trojan_frame_pub(dest: &TargetAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    trojan_frame(dest, port, payload)
}
pub(crate) fn vless_frame_pub(payload: &[u8]) -> Vec<u8> {
    vless_frame(payload)
}
pub(crate) fn drain_trojan_pub(buf: &mut Vec<u8>, out: &mut Vec<(TargetAddr, u16, Vec<u8>)>) -> bool {
    drain_trojan(buf, out)
}
pub(crate) fn drain_vless_pub(
    buf: &mut Vec<u8>,
    dest: &TargetAddr,
    port: u16,
    out: &mut Vec<(TargetAddr, u16, Vec<u8>)>,
) {
    drain_vless(buf, dest, port, out)
}
pub(crate) fn build_socks_udp_pub(dest: &TargetAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    build_socks_udp(dest, port, payload)
}
pub(crate) async fn send_out_pub(
    relay: &UdpSocket,
    client_addr: &tokio::sync::Mutex<Option<SocketAddr>>,
    out: Vec<(TargetAddr, u16, Vec<u8>)>,
) {
    send_out(relay, client_addr, out).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_socks_udp_ipv4() {
        let mut d = vec![0, 0, 0, 1, 8, 8, 8, 8, 0, 53];
        d.extend_from_slice(b"payload");
        let (dest, port, p) = parse_socks_udp(&d).unwrap();
        assert_eq!(dest, TargetAddr::IPv4([8, 8, 8, 8]));
        assert_eq!(port, 53);
        assert_eq!(p, b"payload");
    }

    #[test]
    fn parse_socks_udp_domain() {
        let mut d = vec![0, 0, 0, 3, 3];
        d.extend_from_slice(b"one");
        d.extend_from_slice(&[0x00, 0x35]);
        d.extend_from_slice(b"xy");
        let (dest, port, p) = parse_socks_udp(&d).unwrap();
        assert_eq!(dest, TargetAddr::Domain("one".into()));
        assert_eq!(port, 53);
        assert_eq!(p, b"xy");
    }

    #[test]
    fn parse_socks_udp_rejects_fragment() {
        let d = vec![0, 0, 1, 1, 8, 8, 8, 8, 0, 53];
        assert!(parse_socks_udp(&d).is_none());
    }

    #[test]
    fn trojan_frame_roundtrip() {
        let dest = TargetAddr::IPv4([1, 2, 3, 4]);
        let f = trojan_frame(&dest, 53, b"abc");
        // ATYP+4 addr+2 port+2 len+CRLF+data
        assert_eq!(&f[..9], &[0x01, 1, 2, 3, 4, 0, 53, 0, 3]);
        assert_eq!(&f[9..11], b"\r\n");
        let mut buf = f;
        let mut out = Vec::new();
        assert!(drain_trojan(&mut buf, &mut out));
        assert!(buf.is_empty());
        assert_eq!(out, vec![(dest, 53, b"abc".to_vec())]);
    }

    #[test]
    fn trojan_drain_partial_keeps_buffer() {
        let dest = TargetAddr::Domain("dns.test".into());
        let f = trojan_frame(&dest, 53, b"0123456789");
        let mut buf = f[..f.len() - 3].to_vec();
        let mut out = Vec::new();
        assert!(drain_trojan(&mut buf, &mut out));
        assert!(out.is_empty());
        assert!(!buf.is_empty());
    }

    #[test]
    fn vless_frame_roundtrip() {
        let f = vless_frame(b"hello");
        assert_eq!(&f[..2], &[0, 5]);
        let mut buf = f;
        let mut out = Vec::new();
        drain_vless(&mut buf, &TargetAddr::IPv4([8, 8, 8, 8]), 53, &mut out);
        assert!(buf.is_empty());
        assert_eq!(out, vec![(TargetAddr::IPv4([8, 8, 8, 8]), 53, b"hello".to_vec())]);
    }

    #[test]
    fn build_socks_udp_format() {
        let v = build_socks_udp(&TargetAddr::IPv4([9, 9, 9, 9]), 53, b"z");
        assert_eq!(&v[..3], &[0, 0, 0]);
        assert_eq!(v[3], 0x01);
        assert_eq!(&v[4..8], &[9, 9, 9, 9]);
        assert_eq!(&v[8..10], &[0, 53]);
        assert_eq!(&v[10..], b"z");
    }
}

/// VLESS XUDP (xray modern): handshake memakai CMD TCP (0x01), lalu setiap
/// datagram dibungkus `LEN2 | ATYP ADDR PORT LEN2 DATA` (destination per
/// datagram) — ini standar xray/sing-box untuk VLESS + vision/xtls, dan
/// membuat satu lane bisa melayani banyak tujuan.
async fn run_vless_xudp_lane(
    real: &str,
    bug: &str,
    cfg: &UdpCfg,
    dest: TargetAddr,
    port: u16,
    mut rx: mpsc::Receiver<Dgram>,
    relay: Arc<UdpSocket>,
    client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>>,
) -> Result<(), String> {
    use crate::vless::CMD_TCP;
    use futures_util::{SinkExt, StreamExt};
    // Lane XUDP bersifat SHARED: tujuan di semua datagram dibawa di frame.
    // Hanya dipakai `dest/port` di header handshake (server butuh satu target
    // awal untuk memilih lane UDP).
    corelog!("[xudp] lane shared {}:{}", key_of(&dest, port).0, port);
    let ws = tls_dial::connect_vless_ws(
        real, bug, cfg.tls_port, &cfg.ws_path, cfg.ws_host.as_deref(),
        &cfg.secret, &dest, port, cfg.allow_insecure, CMD_TCP, &cfg.proxy,
    )
    .await?;
    let (mut sink, mut stream) = ws.split();
    let conn = crate::conns::ConnHandleRef::new(crate::conns::open(
        &crate::socks5::target_host_string(&dest),
        port,
        crate::conns::Proto::Udp,
    ));
    let conn_down = conn.clone();
    let conn_up = conn.clone();

    // Arah balik: dekode XUDP lalu kirim ke klien lewat relay socks.
    let relay2 = relay.clone();
    let addr2 = client_addr.clone();
    let down = tokio::spawn(async move {
        let mut pend: Vec<u8> = Vec::new();
        // Head respons VLESS: VER(1) + ADDON_LEN(1) [+ addon]. Ada di awal
        // stream (xray asli juga mengirimnya) dan harus dibuang sebelum XUDP.
        let mut skip: Option<(u8, usize)> = Some((0, 0));
        while let Some(Ok(m)) = stream.next().await {
            if let tokio_tungstenite::tungstenite::Message::Binary(b) = m {
                pend.extend_from_slice(&b);
                if let Some((state, mut need)) = skip {
                    if !pend.is_empty() {
                        match state {
                            0 => { pend.remove(0); skip = Some((1, 0)); }
                            1 => {
                                let n = pend.remove(0) as usize;
                                need = n;
                                skip = if n == 0 { None } else { Some((2, n)) };
                            }
                            _ => {
                                let take = need.min(pend.len());
                                pend.drain(..take);
                                need -= take;
                                skip = if need == 0 { None } else { Some((2, need)) };
                            }
                        }
                    }
                }
                loop {
                    match decode_xudp(&pend) {
                        Some((src, _sport, data, consumed)) => {
                            pend.drain(..consumed);
                            conn_down.add_down(data.len() as u64);
                            if let Some(ca) = *addr2.lock().await {
                                let _ = relay2.send_to(&build_socks_udp(&src, _sport, &data), ca).await;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    // Deadline idle yang DIPERBARUI setiap datagram.
    let idle = if cfg.game_mode { IDLE_TIMEOUT_GAME } else { IDLE_TIMEOUT };
    let mut deadline = tokio::time::Instant::now() + idle;
    loop {
        let dgram = tokio::select! {
            m = rx.recv() => match m { Some(v) => v, None => { corelog!("[xudp] rx tutup"); break } },
            _ = tokio::time::sleep_until(deadline) => { corelog!("[xudp] idle"); break },
        };
        deadline = tokio::time::Instant::now() + idle;
        let (d_dest, d_port, payload) = dgram;
        conn_up.add_up(payload.len() as u64);
        // Tanpa log per datagram: game mengirim puluhan paket/detik dan
        // `corelog!` (format! + tulis stderr/android.log) per paket menambah
        // puluhan mikrodetik sampai milidetik — terasa sebagai ping tidak stabil.
        let mut frame = Vec::with_capacity(2 + 20 + 2 + payload.len());
        let mut inner = Vec::with_capacity(20 + payload.len());
        inner.push(match &d_dest { TargetAddr::IPv4(_) => 0x01, TargetAddr::IPv6(_) => 0x04, _ => 0x02 });
        match &d_dest {
            TargetAddr::IPv4(o) => inner.extend_from_slice(o),
            TargetAddr::IPv6(o) => inner.extend_from_slice(o),
            TargetAddr::Domain(d) => {
                if d.len() > 255 {
                    continue;
                }
                inner.push(d.len() as u8);
                inner.extend_from_slice(d.as_bytes());
            }
        }
        inner.extend_from_slice(&d_port.to_be_bytes());
        inner.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        inner.extend_from_slice(&payload);
        frame.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        frame.extend_from_slice(&inner);
        if sink.send(tokio_tungstenite::tungstenite::Message::Binary(frame)).await.is_err() {
            break;
        }
    }
    down.abort();
    Ok(())
}

/// Decode satu datagram VLESS XUDP: LEN2 | ATYP ADDR PORT LEN2 | DATA.
/// Kembalikan (src, port sumber, payload, consumed).
fn decode_xudp(buf: &[u8]) -> Option<(TargetAddr, u16, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let outer = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + outer {
        return None;
    }
    let b = &buf[2..2 + outer];
    if b.len() < 5 {
        return None;
    }
    let mut p = 0usize;
    let atyp = b[p];
    p += 1;
    let src = match atyp {
        0x01 => {
            if b.len() < p + 4 { return None; }
            let o: [u8; 4] = b[p..p + 4].try_into().ok()?;
            p += 4;
            TargetAddr::IPv4(o)
        }
        0x02 | 0x03 => {
            if b.len() < p + 1 { return None; }
            let l = b[p] as usize;
            p += 1;
            if b.len() < p + l { return None; }
            let d = String::from_utf8_lossy(&b[p..p + l]).into_owned();
            p += l;
            TargetAddr::Domain(d)
        }
        _ => return None,
    };
    if b.len() < p + 4 { return None; }
    let sport = u16::from_be_bytes([b[p], b[p + 1]]);
    p += 2; // port sumber — dipakai agar relay mengembalikan port asli
    let len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if b.len() < p + len { return None; }
    Some((src, sport, b[p..p + len].to_vec(), 2 + outer))
}
