//! Log akses server, format sing-box, untuk deteksi IP online di bot.
//!
//! Bot mem-parse `server.logPath` dengan regex (SINGBOX_FIXES.md):
//!   `(?:INFO|WARN)\[(RFC3339 UTC)\].*?user\s+(\S+)[:\s]+connection from\s+([\d.a-fA-F:]+)[:]?`
//! jadi tiap koneksi yang lolos autentikasi harus menulis satu baris:
//!   `INFO[2026-12-11T07:00:00Z] inbound[vless-in]: user (budi): connection from 1.2.3.4:5678`
//!
//! Log ditulis ke file (append, buka-tutup per baris supaya rotasi/logrotate
//! aman) dan juga ke stderr.

use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static LOG_PATH: Mutex<Option<String>> = Mutex::new(None);

/// Buang karakter yang bisa memalsukan baris log (newline, CR) dari nilai
/// config seperti nama user dan tag inbound.
fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

/// Set path log akses. `None` = hanya stderr (dipakai saat tes).
pub fn set_log_path(path: Option<String>) {
    if let Ok(mut p) = LOG_PATH.lock() {
        *p = path;
    }
}

/// Format waktu RFC3339 UTC tanpa dependensi (cukup presisi detik).
fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // konversi manual (kalender proleptic Gregorian)
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let mut y = 1970i64;
    let mut d = days as i64;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let yd = if leap { 366 } else { 365 };
        if d < yd {
            break;
        }
        d -= yd;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mo = 0usize;
    while mo < 12 && d >= mdays[mo] {
        d -= mdays[mo];
        mo += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        mo + 1,
        d + 1,
        h,
        m,
        s
    )
}

/// Tulis baris akses untuk koneksi user.
///
/// Ada dua bentuk log yang diparse ekosistem bot, jadi keduanya ditulis:
///
/// 1. Bentuk sing-box (dipakai bot pusat / SINGBOX_FIXES.md):
///    `INFO[2026-12-11T00:42:18Z] [sing-box] inbound[vless-in]: user budi  connection from 1.2.3.4:5678`
///    regex: `(?:INFO|WARN)\[(RFC3339)\].*?user\s+(\S+)[:\s]+connection from\s+([\d.a-fA-F:]+)[:]?`
///    (dua spasi setelah nama: dengan `user budi: ` regex menangkap `budi:`
///    karena `\S+` juga memuat titik dua.)
///
/// 2. Bentuk `api-server.js` (dibaca saat /api/monitoring/online-ips):
///    `2026-12-11 00:42:18 INFO [1] [vless-in]: [budi] inbound[vless-in]: inbound connection from 1.2.3.4:5678`
///    regex: `(20\d\d-\d\d-\d\d \d\d:\d\d:\d\d)\s+INFO\s+\[(\d+)` (perhatikan spasi sebelum `[`),
///           `inbound connection from\s+([\d.]+):\d+`, `\]:\s+\[([^\]]+)\]\s+inbound`
///    (regex IP di api-server.js hanya `[\d.]+`, jadi IPv6 tidak dikenali;
///    IPv6 tetap ditulis bracketed agar baris lain tidak salah potong.)
///
/// Baris yang tidak cocok dengan parser cukup diabaikan, jadi menulis dua
/// bentuk aman untuk versi bot lama maupun baru.
pub fn log_access(tag: &str, user: &str, peer: std::net::SocketAddr) {
    log_access_with_ip(tag, user, peer, None);
}

/// `real_ip` = IP klien asli dari header proxy (haproxy `option forwardfor`
/// mengirim `X-Forwarded-For`, atau PROXY protocol `PROXY TCP4 ip ip port port`).
/// Tanpa ini semua log berisi 127.0.0.1 dan fitur online-ips/limit IP di panel
/// tidak pernah melihat user apa pun.
pub fn log_access_with_ip(
    tag: &str,
    user: &str,
    peer: std::net::SocketAddr,
    real_ip: Option<std::net::IpAddr>,
) {
    let ts = now_rfc3339(); // 2026-12-11T00:42:18Z
    let human = now_human(); // 2026-12-11 00:42:18
    // Nama/tag dari config tidak boleh memalsukan baris log: buang newline/CR.
    let user = sanitize(user);
    let tag = sanitize(tag);
    // DUA spasi sebelum `connection` (bukan `: `): regex bot
    // `user\s+(\S+)[:\s]+connection from` menangkap `\S+` termasuk titik dua,
    // jadi `user budi: connection` terbaca sebagai user "budi:". Dengan dua
    // spasi, `\S+` berhenti di "budi" dan `[:\s]+` cocok dengan spasi.
    let client = real_ip.unwrap_or_else(|| peer.ip());
    let ip = if client.is_ipv6() {
        format!("[{client}]")
    } else {
        client.to_string()
    };
    let line1 = format!(
        "INFO[{}] [sing-box] inbound[{}]: user {}  connection from {}:{}",
        ts,
        tag,
        user,
        ip,
        peer.port()
    );
    let line2 = format!(
        "{} INFO [1] [{}]: [{}] inbound[{}]: inbound connection from {}:{}",
        human,
        tag,
        user,
        tag,
        ip,
        peer.port()
    );
    eprintln!("{line1}");
    if let Ok(p) = LOG_PATH.lock() {
        if let Some(path) = p.as_deref() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{line1}");
                let _ = writeln!(f, "{line2}");
            }
        }
    }
}

/// Waktu sekarang dalam bentuk yang ditulis ke log (`YYYY-MM-DD HH:MM:SS`).
pub fn now_human() -> String {
    let ts = now_rfc3339();
    format!("{} {}", &ts[..10], &ts[11..19])
}

/// Epoch milidetik dari komponen UTC (tanpa dependensi). Dipakai parser
/// online-ips agen HTTP.
pub fn epoch_ms(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> u64 {
    // hari sejak 1970-01-01
    let mut days: i64 = 0;
    for yy in 1970..y {
        days += if (yy % 4 == 0 && yy % 100 != 0) || yy % 400 == 0 { 366 } else { 365 };
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for i in 0..(mo - 1).clamp(0, 11) {
        days += mdays[i as usize];
    }
    days += d - 1;
    let secs = days * 86_400 + h * 3_600 + mi * 60 + s;
    (secs.max(0) as u64) * 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        let s = now_rfc3339();
        assert_eq!(s.len(), 20, "{s}");
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
    }
}
