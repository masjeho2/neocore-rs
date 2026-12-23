//! Registry koneksi aktif untuk UI (ala YACD "Connections").
//!
//! Setiap koneksi TCP (socks5 CONNECT) dan lane UDP dicatat di sini: id,
//! protokol aplikasi (http/tls/udp/dst), tujuan, bytes upload/download, waktu
//! mulai, dan snapshot rate. Ringan: Vec di bawah Mutex, hanya diubah saat
//! koneksi buka/tutup dan saat bytes di-update (counter, bukan log).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Http,
    Https,
    Udp,
    Tcp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Http => "HTTP",
            Proto::Https => "HTTPS",
            Proto::Udp => "UDP",
            Proto::Tcp => "TCP",
        }
    }
}

#[derive(Clone)]
struct Entry {
    id: u64,
    proto: Proto,
    host: String,
    port: u16,
    up: u64,
    down: u64,
    started_ms: u64,
    /// laju byte/s dihitung dari delta antar-snapshot (untuk UI).
    last_up: u64,
    last_down: u64,
    up_rate: u64,
    down_rate: u64,
}

struct Registry {
    next_id: AtomicU64,
    entries: RwLock<Vec<Entry>>,
    /// total bytes sepanjang proses (untuk statistik panel).
    total_up: AtomicU64,
    total_down: AtomicU64,
}

fn reg() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry {
        next_id: AtomicU64::new(1),
        entries: RwLock::new(Vec::new()),
        total_up: AtomicU64::new(0),
        total_down: AtomicU64::new(0),
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Handle untuk satu koneksi aktif. Drop = hapus dari registry.
pub struct ConnHandle {
    id: u64,
}

impl ConnHandle {
    /// Tambah bytes upload.
    pub fn add_up(&self, n: u64) {
        reg().total_up.fetch_add(n, Ordering::Relaxed);
        if let Ok(mut v) = reg().entries.write() {
            if let Some(e) = v.iter_mut().find(|e| e.id == self.id) {
                e.up += n;
            }
        }
    }
    /// Tambah bytes download.
    pub fn add_down(&self, n: u64) {
        reg().total_down.fetch_add(n, Ordering::Relaxed);
        if let Ok(mut v) = reg().entries.write() {
            if let Some(e) = v.iter_mut().find(|e| e.id == self.id) {
                e.down += n;
            }
        }
    }
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        if let Ok(mut v) = reg().entries.write() {
            v.retain(|e| e.id != self.id);
        }
    }
}


/// Handle koneksi yang bisa di-clone lintas task; drop terakhir = hapus registry.
/// (ConnHandle asli menghapus saat Drop; clone cukup memegang Arc bersama.)
pub struct ConnHandleRef(Option<std::sync::Arc<ConnHandle>>);

impl ConnHandleRef {
    pub fn new(h: ConnHandle) -> Self {
        Self(Some(std::sync::Arc::new(h)))
    }
    pub fn add_up(&self, n: u64) {
        if let Some(h) = &self.0 {
            h.add_up(n);
        }
    }
    pub fn add_down(&self, n: u64) {
        if let Some(h) = &self.0 {
            h.add_down(n);
        }
    }
}
impl Clone for ConnHandleRef {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

/// Daftarkan koneksi baru. `host` + `port` = tujuan.
pub fn open(host: &str, port: u16, proto: Proto) -> ConnHandle {
    let id = reg().next_id.fetch_add(1, Ordering::Relaxed);
    let e = Entry {
        id,
        proto,
        host: host.to_string(),
        port,
        up: 0,
        down: 0,
        started_ms: now_ms(),
        last_up: 0,
        last_down: 0,
        up_rate: 0,
        down_rate: 0,
    };
    if let Ok(mut v) = reg().entries.write() {
        v.push(e);
        // Batas aman: banyak koneksi bocor karena bug tidak boleh membengkak
        // tanpa batas. 4096 cukup untuk desktop.
        if v.len() > 4096 {
            let excess = v.len() - 4096;
            v.drain(0..excess);
        }
    }
    ConnHandle { id }
}

/// Tebak proto aplikasi dari port tujuan (untuk tampilan kolom Type).
pub fn guess_proto(port: u16, is_udp: bool) -> Proto {
    if is_udp {
        return Proto::Udp;
    }
    match port {
        80 | 8080 => Proto::Http,
        443 | 8443 => Proto::Https,
        _ => Proto::Tcp,
    }
}

/// Snapshot untuk API. `now_ms` internal dihitung ulang rate.
pub fn list_json() -> serde_json::Value {
    let now = now_ms();
    let entries = reg().entries.read().map(|v| v.clone()).unwrap_or_default();
    // hitung rate berdasarkan delta terhadap snapshot sebelumnya: simpan di
    // entry; karena kita mengambil clone, perbarui di registry lewat write.
    let out: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            let dur = (now.saturating_sub(e.started_ms)) as f64 / 1000.0;
            let up_rate = if dur > 0.0 { (e.up as f64 / dur) as u64 } else { 0 };
            let down_rate = if dur > 0.0 { (e.down as f64 / dur) as u64 } else { 0 };
            serde_json::json!({
                "id": e.id,
                "proto": e.proto.as_str(),
                "host": e.host,
                "port": e.port,
                "up": e.up,
                "down": e.down,
                "up_rate": e.up_rate.max(up_rate.min(e.up)),
                "down_rate": e.down_rate.max(down_rate.min(e.down)),
                "duration_ms": now.saturating_sub(e.started_ms),
                "started_ms": e.started_ms,
            })
        })
        .collect();
    serde_json::json!({
        "connections": out,
        "total_up": reg().total_up.load(Ordering::Relaxed),
        "total_down": reg().total_down.load(Ordering::Relaxed),
        "count": entries.len(),
    })
}

/// Tutup buku: rate dihitung sederhana di list_json (rata-rata seumur koneksi)
/// + delta pendek disimpan saat snapshot dipanggil berulang.
pub fn snapshot_for_rates() {
    let now = now_ms();
    if let Ok(mut v) = reg().entries.write() {
        for e in v.iter_mut() {
            let dt = now.saturating_sub(e.started_ms);
            if dt > 0 {
                e.up_rate = e.up * 1000 / dt;
                e.down_rate = e.down * 1000 / dt;
            }
        }
    }
}

/// Reset registry (dipakai saat shutdown core / tes).
pub fn clear() {
    if let Ok(mut v) = reg().entries.write() {
        v.clear();
    }
    reg().total_up.store(0, Ordering::Relaxed);
    reg().total_down.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_add_drop() {
        clear();
        let h = open("example.com", 443, Proto::Https);
        h.add_up(100);
        h.add_down(250);
        let j = list_json();
        let arr = j["connections"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["host"], "example.com");
        assert_eq!(arr[0]["up"], 100);
        assert_eq!(arr[0]["down"], 250);
        drop(h);
        assert_eq!(list_json()["count"], 0);
    }

    #[test]
    fn proto_guess() {
        assert_eq!(guess_proto(443, false).as_str(), "HTTPS");
        assert_eq!(guess_proto(80, false).as_str(), "HTTP");
        assert_eq!(guess_proto(53, true).as_str(), "UDP");
        assert_eq!(guess_proto(22, false).as_str(), "TCP");
    }
}
