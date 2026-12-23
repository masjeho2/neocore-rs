//! `sb_check` — validasi config sing-box terhadap daftar fitur yang didukung
//! onering-server. Dipakai skrip deploy sebelum restart core:
//!
//!   sb_check --config /etc/sing-box/config.json
//!
//! Keluar 0 bila config bisa dijalankan core apa adanya (field yang tidak
//! dikenal diabaikan), 1 bila ada inbound yang akan hilang diam-diam.
//!
//! Logika validasi ada di `onering_rs::server::check` supaya `sing-box check`
//! (dipanggil skrip install saat start gagal) memberi hasil yang sama.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut path = "/etc/sing-box/config.json".to_string();
    let mut strict = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                path = args.get(i + 1).cloned().unwrap_or(path);
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!("pakai: sb_check [--config FILE] [--strict]");
                return;
            }
            _ => i += 1,
        }
    }
    std::process::exit(onering_rs::server::check::run(&path, strict));
}
