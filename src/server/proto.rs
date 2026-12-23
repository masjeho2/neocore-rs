//! Handler inbound untuk core server (onering-server).
//!
//! Satu fungsi per protokol: buka header (trojan/vless/vmess) lalu sambungkan
//! byte-stream ke target. Framing UDP juga di sini, dipakai oleh WS/gRPC.
//!
//! Format mengikuti sisi klien kiti (lihat trojan.rs/vless.rs/vmess.rs) supaya
//! klien NeoVPN existing langsung kompatibel.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::corelog;
use crate::trojan::TargetAddr;

/// Target yang sudah di-parse dari header inbound.
#[derive(Clone, Debug)]
pub struct Target {
    pub addr: TargetAddr,
    pub port: u16,
}

impl Target {
    pub fn as_dial(&self) -> String {
        match &self.addr {
            TargetAddr::IPv4(o) => format!("{}.{}.{}.{}:{}", o[0], o[1], o[2], o[3], self.port),
            TargetAddr::IPv6(o) => format!("[{}]:{}", std::net::Ipv6Addr::from(*o), self.port),
            TargetAddr::Domain(d) => format!("{d}:{}", self.port),
        }
    }
}

/// Baca satu address (ATYP+ADDR) + port dari stream.
async fn read_target<R: AsyncRead + Unpin>(r: &mut R) -> Result<Target, String> {
    let atyp = r.read_u8().await.map_err(|e| format!("atyp: {e}"))?;
    let addr = match atyp {
        0x01 => {
            let mut o = [0u8; 4];
            r.read_exact(&mut o).await.map_err(|e| format!("ipv4: {e}"))?;
            TargetAddr::IPv4(o)
        }
        0x02 => {
            let l = r.read_u8().await.map_err(|e| format!("len: {e}"))? as usize;
            let mut d = vec![0u8; l];
            r.read_exact(&mut d).await.map_err(|e| format!("domain: {e}"))?;
            TargetAddr::Domain(String::from_utf8_lossy(&d).into_owned())
        }
        0x03 => {
            let l = r.read_u8().await.map_err(|e| format!("len: {e}"))? as usize;
            let mut d = vec![0u8; l];
            r.read_exact(&mut d).await.map_err(|e| format!("domain: {e}"))?;
            TargetAddr::Domain(String::from_utf8_lossy(&d).into_owned())
        }
        0x04 => {
            // IPv6 dimatikan: VPS tidak punya rute global, klien hanya akan
            // menunggu timeout. Tolak cepat + baca address supaya stream tetap
            // sinkron bila pemanggil melanjutkan.
            let mut o = [0u8; 16];
            r.read_exact(&mut o).await.map_err(|e| format!("ipv6: {e}"))?;
            return Err("ipv6 nonaktif".into());
        }
        _ => return Err(format!("atyp tak dikenal: {atyp}")),
    };
    let mut pb = [0u8; 2];
    r.read_exact(&mut pb).await.map_err(|e| format!("port: {e}"))?;
    Ok(Target { addr, port: u16::from_be_bytes(pb) })
}

/// Baca ATYP+ADDR saja (port sudah dibaca pemanggil) — dipakai VLESS.
async fn read_addr_with_port<R: AsyncRead + Unpin>(r: &mut R, port: u16) -> Result<Target, String> {
    let atyp = r.read_u8().await.map_err(|e| format!("atyp: {e}"))?;
    let addr = match atyp {
        0x01 => {
            let mut o = [0u8; 4];
            r.read_exact(&mut o).await.map_err(|e| format!("ipv4: {e}"))?;
            TargetAddr::IPv4(o)
        }
        0x02 | 0x03 => {
            let l = r.read_u8().await.map_err(|e| format!("len: {e}"))? as usize;
            let mut d = vec![0u8; l];
            r.read_exact(&mut d).await.map_err(|e| format!("domain: {e}"))?;
            TargetAddr::Domain(String::from_utf8_lossy(&d).into_owned())
        }
        0x04 => {
            // IPv6 dimatikan: VPS tidak punya rute global, klien hanya akan
            // menunggu timeout. Tolak cepat + baca address supaya stream tetap
            // sinkron bila pemanggil melanjutkan.
            let mut o = [0u8; 16];
            r.read_exact(&mut o).await.map_err(|e| format!("ipv6: {e}"))?;
            return Err("ipv6 nonaktif".into());
        }
        _ => return Err(format!("atyp tak dikenal: {atyp}")),
    };
    Ok(Target { addr, port })
}

pub fn atyp_of(t: &TargetAddr) -> u8 {
    match t {
        TargetAddr::IPv4(_) => 0x01,
        TargetAddr::IPv6(_) => 0x04,
        TargetAddr::Domain(_) => 0x03, // trojan & socks: domain = 0x03
    }
}

fn push_target(out: &mut Vec<u8>, t: &TargetAddr, port: u16) {
    out.push(atyp_of(t));
    match t {
        TargetAddr::IPv4(o) => out.extend_from_slice(o),
        TargetAddr::IPv6(o) => out.extend_from_slice(o),
        TargetAddr::Domain(d) => {
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

/// --- TROJAN: hex(SHA224(pw)) CRLF CMD ATYP ADDR PORT CRLF ---
pub async fn trojan_handshake<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[(String, String)],
) -> Result<(Target, u8, String), String> {
    use sha2::{Digest, Sha224};
    let mut seen = [0u8; 56];
    r.read_exact(&mut seen).await.map_err(|e| format!("trojan hash: {e}"))?;
    // CRLF setelah hash: 2 byte
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await.map_err(|e| format!("trojan crlf: {e}"))?;
    if crlf != *b"\r\n" {
        return Err("trojan: format rusak".into());
    }
    let mut matched = None;
    // Konstan-waktu: tetap bandingkan SEMUA user tanpa keluar lebih awal, dan
    // akumulasi selisih lewat operasi non-short-circuit. `eq_ignore_ascii_case`
    // berhenti di byte pertama yang beda, sehingga waktu handshake membocorkan
    // hash password yang valid byte demi byte.
    let mut found = 0u8;
    let mut found_name = String::new();
    for (name, password) in users {
        let verifier = Sha224::digest(password.as_bytes());
        let mut hex = String::with_capacity(56);
        for b in verifier {
            hex.push_str(&format!("{b:02x}"));
        }
        let mut diff = 0u8;
        for (a, b) in seen.iter().zip(hex.as_bytes()) {
            diff |= a.to_ascii_lowercase() ^ b.to_ascii_lowercase();
        }
        // diff == 0 hanya untuk user yang cocok; simpan yang pertama tanpa
        // cabang yang bergantung pada data.
        let is_match = u8::from(diff == 0) & if found == 0 { 1 } else { 0 };
        if is_match == 1 {
            found_name = name.clone();
        }
        found |= is_match;
    }
    if found == 1 {
        matched = Some(found_name);
    }
    let name = matched.ok_or("trojan: password salah")?;
    let cmd = r.read_u8().await.map_err(|e| format!("trojan cmd: {e}"))?;
    let target = read_target(r).await?;
    let mut tail = [0u8; 2];
    r.read_exact(&mut tail).await.map_err(|e| format!("trojan tail: {e}"))?;
    Ok((target, cmd, name))
}

/// --- VLESS: VER UUID16 ADDON_LEN CMD PORT ATYP ADDR ---
pub async fn vless_handshake<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[(String, String)],
) -> Result<(Target, u8, [u8; 16], String), String> {
    let mut ver = [0u8; 17]; // VER + UUID
    r.read_exact(&mut ver).await.map_err(|e| format!("vless ver: {e}"))?;
    let mut name = None;
    for (n, uuid) in users {
        if let Some(want) = crate::vmess::parse_uuid(uuid) {
            if ver[1..17] == want {
                name = Some(n.clone());
                break;
            }
        }
    }
    let name = name.ok_or("vless: UUID salah")?;
    let addon_len = r.read_u8().await.map_err(|e| format!("vless addon: {e}"))? as usize;
    if addon_len > 0 {
        let mut skip = vec![0u8; addon_len];
        r.read_exact(&mut skip).await.map_err(|e| format!("vless addon skip: {e}"))?;
    }
    let cmd = r.read_u8().await.map_err(|e| format!("vless cmd: {e}"))?;
    // Mux (0x03) tidak membawa alamat — tujuan ada di frame mux (xray dummy
    // `v1.mux.cool`). Membaca addr di sini membuat header mux ditolak
    // "atyp tak dikenal: 0".
    if cmd == 0x03 {
        return Ok((
            Target { addr: TargetAddr::Domain("v1.mux.cool".into()), port: 0 },
            cmd,
            ver[1..17].try_into().unwrap(),
            name,
        ));
    }
    // Wire VLESS: CMD, PORT(2), ATYP, ADDR (beda dari trojan/socks: ATYP, ADDR, PORT).
    let mut pb = [0u8; 2];
    r.read_exact(&mut pb).await.map_err(|e| format!("vless port: {e}"))?;
    let target = read_addr_with_port(r, u16::from_be_bytes(pb)).await?;
    Ok((target, cmd, ver[1..17].try_into().unwrap(), name))
}

/// Header respons VLESS: VER(0) + ADDON_LEN(0).
pub fn vless_response_head() -> [u8; 2] {
    [0x00, 0x00]
}

/// --- VMESS: header AEAD (uuid cmdkKey) ---
pub struct VmessSession {
    pub target: Target,
    pub command: u8,
    /// Bit option dari header (diagnostik/log saja).
    pub option: u8,
    /// Security body dari header.
    pub security: u8,
    pub resp_v: u8,
    pub resp_keys: crate::vmess::RespKeys,
    /// Cipher dekripsi chunk body dari klien.
    pub req_cipher: crate::vmess::DataCipher,
    /// Byte sesudah header yang sudah terbaca (chunk body pertama).
    rest: Vec<u8>,
    /// Nama akun yang cocok (untuk counter per user).
    pub user: String,
}

/// Buka header VMess dari byte stream. `first` harus sudah berisi aria byte
/// awal (tunggu sampai cukup). Mengembalikan sisa byte yang belum dipakai.
pub async fn vmess_handshake<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[(String, String)],
) -> Result<VmessSession, String> {
    use crate::vmess;
    // Coba semua cmdKey; authID (AES) menentukan UUID yang benar.
    let keys: Vec<(String, vmess::ServerKeys)> = users
        .iter()
        .filter_map(|(n, uuid)| vmess::ServerKeys::from_uuid(uuid).map(|k| (n.clone(), k)))
        .collect();
    if keys.is_empty() {
        return Err("vmess: tidak ada uuid valid di config".into());
    }
    // Baca bertahap: header VMess AEAD punya panjang variabel (addr domain).
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 256];
    loop {
        // Header VMess AEAD maksimal 128+16+... bytes; 4 KB sudah jauh di atas
        // batas protokol. Tanpa batas ini klien bisa mengirim byte acak terus
        // dan `buf` tumbuh tanpa henti selama "belum lengkap" selalu terpenuhi.
        if buf.len() > 4096 {
            return Err("vmess: header terlalu besar".into());
        }
        let need = if buf.len() < 16 + 18 + 8 {
            16 + 18 + 8 - buf.len()
        } else {
            // tahu total dari encLen: 16 + 18 + 8 + (hdr_total + 16)
            // hdr_total belum bisa dibaca sampai authID/len valid; ambil aman 256 lagi.
            512
        };
        let n = r.read(&mut chunk[..need.min(256)]).await.map_err(|e| format!("vmess read: {e}"))?;
        if n == 0 {
            return Err("vmess: stream tutup sebelum header".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut opened = None;
        let mut incomplete = false;
        for (uname, k) in &keys {
            match vmess::open_request_header(&k.cmd_key, &buf) {
                Ok(h) => {
                    opened = Some((uname.clone(), h));
                    break;
                }
                Err(e) if e.contains("belum lengkap") => incomplete = true,
                Err(_) => {}
            }
        }
        match opened {
            Some((uname, h)) => {
                let rest = buf.split_off(h.consumed);
                let req_cipher =
                    vmess::server_body_cipher(&h.req_key, &h.req_iv, h.security, h.option);
                let resp_keys =
                    vmess::server_resp_keys(&h.req_key, &h.req_iv, h.security, h.option);
                // sisa byte awal (chunk body pertama) tidak bisa dipush balik ke
                // `r`; simpan di session lewat ret_rest.
                let mut s = VmessSession {
                    target: Target { addr: h.target, port: h.port },
                    command: h.command,
                    option: h.option,
                    security: h.security,
                    resp_v: h.resp_v,
                    resp_keys,
                    req_cipher,
                    rest,
                    user: uname,
                };
                return Ok(s);
            }
            // Belum cukup byte untuk header: baca lagi.
            None if incomplete => continue,
            None => return Err("vmess: header tidak cocok dengan uuid manapun".into()),
        }
    }
}

impl VmessSession {
    /// Sisa byte setelah header (chunk body pertama) yang harus diproses dulu.
    pub fn take_rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.rest)
    }
}

/// Payload header respons VMess.
///
/// Format xray: V(1) + option(1) + reserved(1) + reserved(1) = **4 byte**.
/// Dulu kita hanya mengirim 2 byte; sing-box menoleransi (payload di-truncate
/// tanpa validasi), tetapi xray (`protocol.ResponseHeader.Decode`) membaca
/// byte ke-2 dan ke-3 dan gagal dengan "unexpected EOF" — inilah kenapa klien
/// xray tidak bisa terhubung ke core ini.
pub fn vmess_response_payload(resp_v: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(4);
    p.push(resp_v); // byte pertama WAJIB sama dengan respV dari header klien
    p.push(0x00); // option
    p.push(0x00); // reserved
    p.push(0x00); // reserved
    p
}

// --- Relay TCP ---
/// Salin dua arah sampai salah satu tutup. `pending_in` adalah byte yang sudah
/// dibaca dari sisi klien (mis. sisa setelah header VMess) — ditulis dulu ke
/// target sebelum relay dimulai.
pub async fn relay_tcp<A, B>(a: A, b: B, pending_in: Vec<u8>) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    // Buffer 64 KB (tokio default hanya 8 KB) — 8 KB/chunk membuat relay
    // TCP lambat dan membebani allocator di transfer besar.
    const BUF: usize = 64 * 1024;
    let up = tokio::spawn(async move {
        if !pending_in.is_empty() && bw.write_all(&pending_in).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_buf(&mut tokio::io::BufReader::with_capacity(BUF, &mut ar), &mut bw).await;
        let _ = bw.shutdown().await;
    });
    let down = tokio::spawn(async move {
        let _ = tokio::io::copy_buf(&mut tokio::io::BufReader::with_capacity(BUF, &mut br), &mut aw).await;
        let _ = aw.shutdown().await;
    });
    let _ = up.await;
    let _ = down.await;
    Ok(())
}

// --- UDP (framing protokol) ---
/// Satu lane UDP: kirim datagram ter-encode ke tunnel, terima & dekode balik.
#[derive(Clone, Copy, PartialEq)]
pub enum UdpProto {
    Trojan,
    Vless,
    Vmess,
}

/// Encode datagram UDP keluar untuk trojan: CMD header + CRLF + LEN2 + DATA.
pub fn encode_trojan_udp(target: &TargetAddr, port: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + 20 + data.len());
    push_target(&mut v, target, port);
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(data);
    v
}

/// Encode datagram VLESS: LEN2 + DATA (header CMD sudah dikirim saat handshake).
pub fn encode_vless_udp(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + data.len());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// Decode satu datagram VLESS dari byte stream. Kembalikan (data, terpakai)
/// atau None bila belum lengkap.
pub fn decode_vless_udp(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return None;
    }
    Some((buf[2..2 + len].to_vec(), 2 + len))
}

/// Decode datagram trojan dari byte stream: ATYP ADDR PORT LEN2 CRLF DATA.
pub fn decode_trojan_udp(buf: &[u8]) -> Option<(TargetAddr, u16, Vec<u8>, usize)> {
    if buf.is_empty() {
        return None;
    }
    let mut p = 0usize;
    let atyp = buf[p];
    p += 1;
    let addr = match atyp {
        0x01 => {
            if buf.len() < p + 4 { return None; }
            let o: [u8; 4] = buf[p..p + 4].try_into().ok()?;
            p += 4;
            TargetAddr::IPv4(o)
        }
        0x03 => {
            if buf.len() < p + 1 { return None; }
            let l = buf[p] as usize;
            p += 1;
            if buf.len() < p + l { return None; }
            let d = String::from_utf8_lossy(&buf[p..p + l]).into_owned();
            p += l;
            TargetAddr::Domain(d)
        }
        _ => return None,
    };
    if buf.len() < p + 4 { return None; }
    let port = u16::from_be_bytes([buf[p], buf[p + 1]]);
    p += 2;
    let len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    if buf.len() < p + 2 { return None; }
    // CRLF wajib (sama seperti parser sisi klien di udp.rs); frame rusak jangan
    // diteruskan ke tujuan.
    if buf[p] != b'\r' || buf[p + 1] != b'\n' {
        return None;
    }
    p += 2;
    if buf.len() < p + len { return None; }
    let data = buf[p..p + len].to_vec();
    Some((addr, port, data, p + len))
}

/// Relay UDP lokal: buat socket per lane, kirim balik ke klien.
pub struct UdpRelay {
    pub lanes: Arc<Mutex<HashMap<(String, u16), Arc<UdpSocket>>>>,
}

/// TargetAddr dari teks "host:port" (termasuk IPv4 & domain). Tidak dipakai
/// untuk IPv6 (core belum mendukung).
pub fn parse_target(s: &str) -> Option<Target> {
    let (h, p) = s.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    let addr = if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        TargetAddr::IPv4(ip.octets())
    } else if h.starts_with('[') || h.contains(':') {
        return None;
    } else {
        TargetAddr::Domain(h.to_string())
    };
    Some(Target { addr, port })
}

/// VLESS XUDP (klien kita): outer LEN2 | ATYP ADDR PORT | LEN2 | DATA.
/// Target dibawa per datagram supaya satu lane bisa banyak tujuan.
/// Kembalikan (target, port, data, terpakai) atau None bila belum lengkap.
pub fn decode_vless_xudp(buf: &[u8]) -> Option<(TargetAddr, u16, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let outer = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + outer {
        return None;
    }
    let b = &buf[2..2 + outer];
    let mut p = 0usize;
    let atyp = *b.first()?;
    p += 1;
    let addr = match atyp {
        0x01 => {
            let o: [u8; 4] = b.get(p..p + 4)?.try_into().ok()?;
            p += 4;
            TargetAddr::IPv4(o)
        }
        0x02 | 0x03 => {
            let l = *b.get(p)? as usize;
            p += 1;
            let d = b.get(p..p + l)?;
            p += l;
            TargetAddr::Domain(String::from_utf8_lossy(d).into_owned())
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
    p += 2;
    let len = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    let data = b.get(p..p + len)?.to_vec();
    Some((addr, port, data, 2 + outer))
}

/// Encode balasan XUDP dengan framing yang sama: outer LEN2 | ATYP ADDR PORT | LEN2 | DATA.
pub fn encode_vless_xudp(target: &TargetAddr, port: u16, data: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + 1 + 17 + 2 + 2 + data.len());
    match target {
        TargetAddr::IPv4(o) => {
            inner.push(0x01);
            inner.extend_from_slice(o);
        }
        TargetAddr::IPv6(o) => {
            inner.push(0x03);
            inner.extend_from_slice(o);
        }
        TargetAddr::Domain(d) => {
            inner.push(0x02);
            inner.push(d.len() as u8);
            inner.extend_from_slice(d.as_bytes());
        }
    }
    inner.extend_from_slice(&port.to_be_bytes());
    // Outer length hanya u16: payload > 65535-header akan wrap dan membuat
    // klien desinkron. Datagram UDP tidak pernah sebesar itu, jadi tolak.
    let payload = if inner.len() + 2 + data.len() + 2 > 65535 {
        &data[..0]
    } else {
        data
    };
    inner.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    inner.extend_from_slice(payload);
    let mut v = Vec::with_capacity(2 + inner.len());
    v.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    v.extend_from_slice(&inner);
    v
}


/// Decode datagram VLESS UDP memakai target dari header: LEN2 | DATA.
pub fn decode_vless_udp_header(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return None;
    }
    Some((buf[2..2 + len].to_vec(), 2 + len))
}

// ---------------------------------------------------------------------------
// Mux (xray `proxy/vless/multiplex`) + XUDP.
//
// Klien xray (dan sing-box) mengubah UDP — kecuali port 53/443 — menjadi
// permintaan MUX: CMD 0x03 dengan target kosong. Isi stream mux adalah frame:
//   LEN2 | SessionID2 | Status1 | Option1 | [Network1 Port2 ATYP ADDR] | LEN2 | DATA
// LEN2 = panjang metadata mulai dari SessionID. Status: 1 NEW, 2 KEEP,
// 3 END, 4 KEEPALIVE. Option bit 0x01 = frame membawa data.
// Alamat memakai urutan xudp.AddrParser: PORT dulu, baru ATYP/ADDR.
// NEW dengan GlobalID 8 byte = XUDP: satu flow per tujuan/koneksi masuk.
// ---------------------------------------------------------------------------

pub const MUX_NEW: u8 = 0x01;
pub const MUX_KEEP: u8 = 0x02;
pub const MUX_END: u8 = 0x03;
pub const MUX_KEEPALIVE: u8 = 0x04;
pub const MUX_OPT_DATA: u8 = 0x01;

pub struct MuxTarget {
    pub target: Target,
    pub network: u8,
    pub global_id: Option<[u8; 8]>,
}

pub struct MuxFrame {
    pub consumed: usize,
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    /// Tujuan; ada untuk NEW, dan untuk KEEP yang membawa flag UDP.
    pub meta: Option<MuxTarget>,
    /// Panjang payload bila bit DATA aktif.
    pub data_len: Option<usize>,
    /// Offset awal payload di dalam buffer.
    pub data_off: usize,
}

/// Tulis PORT + ATYP/ADDR (urutan xray `PortThenAddress`).
pub fn push_mux_addr(out: &mut Vec<u8>, t: &TargetAddr, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
    match t {
        TargetAddr::IPv4(o) => {
            out.push(0x01);
            out.extend_from_slice(o);
        }
        TargetAddr::IPv6(o) => {
            out.push(0x03);
            out.extend_from_slice(o);
        }
        TargetAddr::Domain(d) => {
            // xray `protocol.AddressTypeDomain` = 0x02 (0x03 khusus IPv6), beda
            // dengan SOCKS/trojan yang memakai 0x03 untuk domain.
            out.push(0x02);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
}

/// Baca PORT + ATYP/ADDR di posisi `p`. Mengembalikan (target, posisi baru, atyp).
fn read_mux_addr(b: &[u8], p: usize) -> Option<(Target, usize, u8)> {
    let port = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
    let mut p = p + 2;
    let atyp = *b.get(p)?;
    p += 1;
    let addr = match atyp {
        0x01 => {
            let o: [u8; 4] = b.get(p..p + 4)?.try_into().ok()?;
            p += 4;
            TargetAddr::IPv4(o)
        }
        0x02 | 0x03 => {
            let l = *b.get(p)? as usize;
            p += 1;
            let d = b.get(p..p + l)?;
            p += l;
            TargetAddr::Domain(String::from_utf8_lossy(d).into_owned())
        }
        _ => return None,
    };
    Some((Target { addr, port }, p, atyp))
}

/// Hasil parse frame mux.
pub enum MuxParse {
    /// Frame utuh.
    Frame(MuxFrame),
    /// Byte belum cukup (header atau payload belum lengkap).
    NeedMore,
    /// Framing rusak — lane harus ditutup.
    Bad,
}

/// Parse satu frame mux dari awal `buf`. Sisi server tidak membaca
/// Source/Local (xray: `readSourceAndLocal=false`); sisa metadata setelah
/// alamat pada frame NEW adalah GlobalID 8 byte bila XUDP.
pub fn decode_mux_frame(buf: &[u8]) -> MuxParse {
    if buf.len() < 2 {
        return MuxParse::NeedMore;
    }
    let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if meta_len < 4 || meta_len > 512 {
        return MuxParse::Bad;
    }
    if buf.len() < 2 + meta_len {
        return MuxParse::NeedMore;
    }
    let m = &buf[2..2 + meta_len];
    let session_id = u16::from_be_bytes([m[0], m[1]]);
    let status = m[2];
    let option = m[3];
    if !matches!(status, MUX_NEW | MUX_KEEP | MUX_END | MUX_KEEPALIVE) {
        return MuxParse::Bad;
    }
    let mut meta = None;
    if status == MUX_NEW || (status == MUX_KEEP && m.len() > 4 && m[4] == 0x02) {
        if m.len() < 8 {
            return MuxParse::Bad;
        }
        let network = m[4];
        let Some((target, np, atyp)) = read_mux_addr(m, 5) else {
            return MuxParse::Bad;
        };
        let mut global_id = None;
        if status == MUX_NEW {
            // Server xray hanya membaca GlobalID bila metadata masih menyisakan
            // >=8 byte (XUDP). Tanpa itu frame diperlakukan sebagai non-XUDP.
            if m.len() - np >= 8 {
                let mut g = [0u8; 8];
                g.copy_from_slice(&m[np..np + 8]);
                global_id = Some(g);
            }
            let _ = atyp;
        }
        meta = Some(MuxTarget { target, network, global_id });
    }
    let mut out = MuxFrame {
        consumed: 2 + meta_len,
        session_id,
        status,
        option,
        meta,
        data_len: None,
        data_off: 2 + meta_len,
    };
    if option & MUX_OPT_DATA != 0 {
        if buf.len() < 2 + meta_len + 2 {
            return MuxParse::NeedMore;
        }
        let len = u16::from_be_bytes([buf[2 + meta_len], buf[2 + meta_len + 1]]) as usize;
        if buf.len() < 2 + meta_len + 2 + len {
            return MuxParse::NeedMore;
        }
        out.data_len = Some(len);
        out.data_off = 2 + meta_len + 2;
        out.consumed = 2 + meta_len + 2 + len;
    }
    MuxParse::Frame(out)
}

/// Frame mux balasan satu datagram UDP. NEW hanya pada paket pertama sesi.
pub fn encode_mux_udp_frame(
    session_id: u16,
    target: &TargetAddr,
    port: u16,
    data: &[u8],
    first: bool,
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    let _ = first;
    meta.extend_from_slice(&session_id.to_be_bytes());
    // Balasan UDP selalu KEEP, bukan NEW: pembaca klien untuk XUDP tunggal
    // (`common/xudp.PacketReader`) hanya menerima status KEEP/KEEPALIVE —
    // Status NEW membuat klien menganggap stream selesai (EOF).
    meta.push(MUX_KEEP);
    meta.push(MUX_OPT_DATA);
    // Alamat selalu disertakan; pembaca klien memakai flag network ini untuk
    // tahu tujuan datagram.
    meta.push(0x02); // UDP
    push_mux_addr(&mut meta, target, port);
    let mut v = Vec::with_capacity(2 + meta.len() + 2 + data.len());
    v.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    v.extend_from_slice(&meta);
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// Frame mux balasan data TCP (stream): metadata lengkap selalu ditulis,
/// payload = potongan stream (bukan batas paket).
pub fn encode_mux_stream_frame(
    session_id: u16,
    target: &TargetAddr,
    port: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(MUX_KEEP);
    meta.push(MUX_OPT_DATA);
    meta.push(0x01); // TCP
    push_mux_addr(&mut meta, target, port);
    let mut v = Vec::with_capacity(2 + meta.len() + 2 + data.len());
    v.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    v.extend_from_slice(&meta);
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// Frame mux END (sesi selesai normal).
pub fn encode_mux_end(session_id: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(6);
    v.extend_from_slice(&4u16.to_be_bytes());
    v.extend_from_slice(&session_id.to_be_bytes());
    v.push(MUX_END);
    v.push(0x00);
    v
}

/// Frame mux END dengan opsi Error (sambungan gagal).
pub fn encode_mux_end_failed(session_id: u16) -> Vec<u8> {
    let mut v = encode_mux_end(session_id);
    v[5] = 0x02;
    v
}
