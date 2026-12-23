//! Dial TCP lewat proxy opsional (mis. `104.17.70.206:80`).
//!
//! Dua mode:
//! 1. **Bawaan** — `Proxy::HttpConnect`: kirim `CONNECT host:port` ke proxy,
//!    proxy menjawab `HTTP/1.1 200`, lalu stream diteruskan apa adanya
//!    (tunnel TCP). Cocok untuk proxy HTTP/SOCKS ala SSH-WS yang mendukung
//!    CONNECT.
//! 2. **IP Cloudflare "preferred"** — bila proxy menolak CONNECT (400/409,
//!    seperti edge Cloudflare murni), dial TIDAK lewat CONNECT. Sebaliknya
//!    koneksi TCP langsung ke IP proxy, dan host tujuan tetap dikirim di
//!    header protokol (Host WS / authority gRPC). Proxy edge akan merutekan
//!    berdasarkan header itu.
//!
//! Setiap mode dicoba berurutan; mode yang berhasil dipakai sesuai hasil uji
//! langsung ke `104.17.70.206` (CONNECT -> 400, dial polos -> 204 OK).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Mode dial ke endpoint proxy.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// `CONNECT host:port` lalu tunnel TCP.
    HttpConnect,
    /// TCP polos ke IP proxy; host tujuan dibawa header protokol.
    PlainDial,
}

/// Proxy opsional untuk semua dial outbound.
#[derive(Clone, Debug, Default)]
pub struct Proxy {
    /// Contoh: "104.17.70.206:80". String kosong = tanpa proxy.
    pub addr: String,
}

impl Proxy {
    pub fn none() -> Self {
        Self { addr: String::new() }
    }

    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into().trim().to_string() }
    }

    pub fn is_some(&self) -> bool {
        !self.addr.is_empty()
    }

    /// Dial ke `target` (hostname/ip:port). Tanpa proxy -> TCP polos.
    pub async fn dial(&self, target: &str) -> Result<TcpStream, String> {
        if !self.is_some() {
            return TcpStream::connect(target)
                .await
                .map_err(|e| format!("dial {target}: {e}"));
        }
        let modes = [Mode::HttpConnect, Mode::PlainDial];
        let mut last = String::new();
        for m in modes {
            match self.dial_mode(m, target).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(format!("proxy {}: {last}", self.addr))
    }

    async fn dial_mode(&self, mode: Mode, target: &str) -> Result<TcpStream, String> {
        let mut tcp = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("dial proxy {}: {e}", self.addr))?;
        let _ = tcp.set_nodelay(true);
        match mode {
            Mode::PlainDial => Ok(tcp),
            Mode::HttpConnect => {
                let req = format!(
                    "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n"
                );
                tcp.write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("proxy kirim CONNECT: {e}"))?;
                let status = read_status_line(&mut tcp).await?;
                // "HTTP/1.1 200 Connection established"
                let code = status
                    .split_whitespace()
                    .nth(1)
                    .and_then(|c| c.parse::<u16>().ok())
                    .ok_or_else(|| format!("proxy balas aneh: {status}"))?;
                if code == 200 {
                    Ok(tcp)
                } else {
                    Err(format!("proxy CONNECT ditolak: {status}"))
                }
            }
        }
    }
}

/// Baca status line + header respons CONNECT sampai baris kosong penutup.
///
/// Dulu hanya baris status yang dibaca; sisa `\r\n` (dan header apa pun dari
/// proxy) tertinggal di stream dan dibaca sebagai awal balasan WS/TLS —
/// tunnel jadi rusak pada proxy yang mengirim header tambahan.
async fn read_status_line(tcp: &mut TcpStream) -> Result<String, String> {
    let mut status = String::new();
    let mut total = 0usize;
    loop {
        let mut line = Vec::with_capacity(128);
        let mut b = [0u8; 1];
        loop {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut b))
                .await
                .map_err(|_| "proxy tidak menjawab (5 s)".to_string())?
                .map_err(|e| format!("proxy baca: {e}"))?;
            if n == 0 {
                return Err("proxy menutup koneksi".into());
            }
            line.push(b[0]);
            total += 1;
            if b[0] == b'\n' {
                break;
            }
            if line.len() > 1024 || total > 8192 {
                return Err("header proxy terlalu panjang".into());
            }
        }
        let text = String::from_utf8_lossy(&line).trim().to_string();
        if status.is_empty() {
            status = text;
            continue;
        }
        // Baris kosong = akhir header respons.
        if text.is_empty() {
            return Ok(status);
        }
    }
}
