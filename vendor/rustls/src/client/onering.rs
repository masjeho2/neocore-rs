//! onering patch: custom TLS extension 0xFF00 (bug host) di ClientHello.
//! Aplikasi memanggil `set_pending(bug_host)` sebelum membuat ClientConfig/koneksi.
//! `take_pending()` mengambil (dan mengosongkan) nilai saat ClientHello di-encode.

use alloc::string::String;
use std::sync::Mutex;

static PENDING: Mutex<Option<String>> = Mutex::new(None);

pub fn set_pending(bug_host: String) {
    if let Ok(mut g) = PENDING.lock() {
        *g = Some(bug_host);
    }
}

pub fn take_pending() -> Option<String> {
    PENDING.lock().ok()?.take()
}
