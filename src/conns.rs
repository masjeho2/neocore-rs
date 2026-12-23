//! Registry koneksi aktif untuk UI (ala YACD "Connections").
//!
//! Setiap koneksi TCP (socks5 CONNECT) dan lane UDP dicatat di sini: id,
//! protokol aplikasi (http/https/udp/tcp), tujuan, bytes upload/download,
//! waktu mulai, dan rate.
//!
//! Desain untuk skala besar (ratusan/ribuan koneksi):
//! - Counter `up`/`down` = `AtomicU64` per koneksi → tidak ada lock global di
//!   jalur data (hanya 2 atomic add per paket).
//! - Peta aktif = `HashMap<u64, Arc<Entry>>` di bawah `Mutex`; lock hanya
//!   dipegang saat koneksi buka/tutup dan saat snapshot UI dibangun.
//! - Drop `ConnHandle` menghapus entri; batas keras 16384 entri sebagai
//!   pengaman (jika penuh, koneksi tertua dibuang).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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

/// Batas keras entri registry (pengaman memori).
const MAX_ENTRIES: usize = 16_384;
/// Batas jumlah koneksi yang dikirim ke UI per snapshot.
pub const MAX_UI_ENTRIES: usize = 2_000;

struct Entry {
    id: u64,
    proto: Proto,
    host: String,
    port: u16,
    up: AtomicU64,
    down: AtomicU64,
    started_ms: u64,
    /// rate terakhir (byte/s) dihitung saat snapshot.
    up_rate: AtomicU64,
    down_rate: AtomicU64,
}

struct Registry {
    next_id: AtomicU64,
    entries: Mutex<HashMap<u64, Arc<Entry>>>,
    total_up: AtomicU64,
    total_down: AtomicU64,
}

fn reg() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry {
        next_id: AtomicU64::new(1),
        entries: Mutex::new(HashMap::new()),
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
    entry: Arc<Entry>,
}

impl ConnHandle {
    /// Tambah bytes upload (tanpa lock: atomic pada entry).
    #[inline]
    pub fn add_up(&self, n: u64) {
        self.entry.up.fetch_add(n, Ordering::Relaxed);
        reg().total_up.fetch_add(n, Ordering::Relaxed);
    }
    /// Tambah bytes download (tanpa lock).
    #[inline]
    pub fn add_down(&self, n: u64) {
        self.entry.down.fetch_add(n, Ordering::Relaxed);
        reg().total_down.fetch_add(n, Ordering::Relaxed);
    }
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        if let Ok(mut m) = reg().entries.lock() {
            m.remove(&self.id);
        }
    }
}

/// Handle koneksi yang bisa di-clone lintas task; drop terakhir = hapus registry.
pub struct ConnHandleRef(Option<Arc<ConnHandle>>);

impl ConnHandleRef {
    pub fn new(h: ConnHandle) -> Self {
        Self(Some(Arc::new(h)))
    }
    #[inline]
    pub fn add_up(&self, n: u64) {
        if let Some(h) = &self.0 {
            h.add_up(n);
        }
    }
    #[inline]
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
    let entry = Arc::new(Entry {
        id,
        proto,
        host: host.to_string(),
        port,
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        started_ms: now_ms(),
        up_rate: AtomicU64::new(0),
        down_rate: AtomicU64::new(0),
    });
    if let Ok(mut m) = reg().entries.lock() {
        if m.len() >= MAX_ENTRIES {
            // Buang entri tertua (id terkecil) agar tidak tumbuh tanpa batas.
            if let Some(oldest) = m.keys().min().copied() {
                m.remove(&oldest);
            }
        }
        m.insert(id, entry.clone());
    }
    ConnHandle { id, entry }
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

/// Snapshot untuk API. Menghitung rate rata-rata (total/durasi) dan
/// membatasi jumlah entri yang dikirim ke UI.
pub fn list_json() -> serde_json::Value {
    let now = now_ms();
    // Clone daftar Arc di bawah lock singkat, lalu bangun JSON di luar lock
    // supaya jalur buka/tutup koneksi tidak tertahan lama.
    let snapshot: Vec<Arc<Entry>> = match reg().entries.lock() {
        Ok(m) => {
            let mut v: Vec<Arc<Entry>> = m.values().cloned().collect();
            v.sort_by_key(|e| e.id);
            v
        }
        Err(_) => Vec::new(),
    };
    let count = snapshot.len();
    let mut out: Vec<serde_json::Value> = Vec::with_capacity(count.min(MAX_UI_ENTRIES));
    for e in snapshot.into_iter().take(MAX_UI_ENTRIES) {
        let up = e.up.load(Ordering::Relaxed);
        let down = e.down.load(Ordering::Relaxed);
        let dur = now.saturating_sub(e.started_ms);
        let (up_rate, down_rate) = if dur > 0 {
            (up * 1000 / dur, down * 1000 / dur)
        } else {
            (0, 0)
        };
        e.up_rate.store(up_rate, Ordering::Relaxed);
        e.down_rate.store(down_rate, Ordering::Relaxed);
        out.push(serde_json::json!({
            "id": e.id,
            "proto": e.proto.as_str(),
            "host": e.host,
            "port": e.port,
            "up": up,
            "down": down,
            "up_rate": up_rate,
            "down_rate": down_rate,
            "duration_ms": dur,
            "started_ms": e.started_ms,
        }));
    }
    serde_json::json!({
        "connections": out,
        "total_up": reg().total_up.load(Ordering::Relaxed),
        "total_down": reg().total_down.load(Ordering::Relaxed),
        "count": count,
        "truncated": count > MAX_UI_ENTRIES,
    })
}

/// Dipertahankan untuk kompatibilitas: rate kini dihitung di list_json.
pub fn snapshot_for_rates() {}

/// Reset registry (dipakai saat shutdown core / tes).
pub fn clear() {
    if let Ok(mut m) = reg().entries.lock() {
        m.clear();
    }
    reg().total_up.store(0, Ordering::Relaxed);
    reg().total_down.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Registry bersifat global; tes yang memakai clear() harus berurutan.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn open_add_drop() {
        let _g = lock();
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

    #[test]
    fn many_connections_scale() {
        let _g = lock();
        clear();
        let mut handles = Vec::new();
        for i in 0..2000u32 {
            let h = open(&format!("h{i}.test"), 443, Proto::Https);
            h.add_up(10);
            h.add_down(20);
            handles.push(h);
        }
        let j = list_json();
        assert_eq!(j["count"], 2000);
        assert_eq!(j["connections"].as_array().unwrap().len(), 2000);
        assert_eq!(j["connections"][0]["host"], "h0.test");
        handles.truncate(1000); // drop 1000 koneksi -> tersisa 1000
        assert_eq!(list_json()["count"], 1000);
        drop(handles);
        clear();
    }
}
