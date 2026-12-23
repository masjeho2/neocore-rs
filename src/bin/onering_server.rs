//! `onering-server` — core server Rust untuk NeoVPN.
//!
//! Drop-in pengganti sing-box pada skrip install masjeho2/singbox-bot:
//!   WS  : 10001 /vmess, 10002 /vless-ws, 10003 /trojan-ws
//!   gRPC: 20001 id-6-vmess-grpc, 20002 id-6-vless-grpc, 20003 id-6-trojan-grpc
//!   Stats: experimental.v2ray_api.listen (default di skrip: 127.0.0.1:8080)
//!
//! Konfigurasi lewat file JSON (format mirip sing-box agar mudah) atau argumen.
//! Nama stat memakai `tag` inbound dari config, mis.
//! `inbound>>>vlessgrpc-in>>>traffic>>>downlink`.
//!
//! Contoh minimal (server.json):
//! {
//!   "inbounds": [
//!     { "type": "vless",  "listen_port": 10002, "path": "/id-6/vless-ws",
//!       "users": [{"uuid": "2d73a2e9-ad75-479c-bef7-5f379c9d2f03"}] },
//!     { "type": "trojan", "listen_port": 10003, "path": "/id-6/trojan-ws",
//!       "users": [{"password": "secret"}] },
//!     { "type": "vmess",  "listen_port": 10001, "path": "/id-6/vmess",
//!       "users": [{"uuid": "..."}] },
//!     { "type": "vless",  "listen_port": 20002,
//!       "transport": {"type": "grpc", "service_name": "id-6-vless-grpc"},
//!       "users": [{"uuid": "..."}] }
//!   ]
//! }
//!
//! Pemakaian:
//!   onering-server --config /etc/sing-box/server.json
//!   onering-server --vless-port 10002 --path /id-6/vless-ws --uuid <uuid>
//!   onering-server --config server.json --stats 127.0.0.1:8080

use onering_rs::server::grpc::{run_grpc_inbound, GrpcInbound};
use onering_rs::server::stats::{counter_for, new_registry, run_stats_api, Registry};
use onering_rs::server::ws::{run_ws_inbound, WsInbound, WsProto};

/// Satu inbound: WS atau gRPC (bedanya hanya transport).
enum Inbound {
    Ws(WsInbound),
    Grpc(GrpcInbound),
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = normalize_args(std::env::args().collect());
    let mut inbounds: Vec<Inbound> = Vec::new();
    let reg: Registry = new_registry();
    onering_rs::server::stats::set_active(reg.clone());

    // Unit systemd `install-singbox-wg.sh` memanggil `sing-box check -c <file>`
    // saat start gagal untuk menampilkan diagnosa. Dukung di sini (tanpa bind
    // port) supaya pesan error tetap berguna dengan core ini.
    if args.get(1).map(|s| s.as_str()) == Some("check") {
        let path = args
            .iter()
            .position(|a| a == "-c" || a == "--config")
            .and_then(|i| arg_value(&args, i))
            .unwrap_or_else(|| "/etc/sing-box/config.json".into());
        std::process::exit(run_check(&path));
    }
    // `sing-box version` / `--help` dipanggil manual saat diagnosa.
    if matches!(args.get(1).map(|s| s.as_str()), Some("version" | "-v" | "--version")) {
        println!("sing-box version {}", env!("CARGO_PKG_VERSION"));
        println!("onering-server (core Rust, sing-box-compatible)");
        return;
    }
    if matches!(args.get(1).map(|s| s.as_str()), Some("-h" | "--help" | "help")) {
        println!("pakai: sing-box [-D <dir>] -c <config.json> run [--api 127.0.0.1:3030]");
        println!("       sing-box check -c <config.json>");
        println!("       sing-box version");
        return;
    }

    if let Some(i) = args.iter().position(|a| a == "--config") {
        let Some(path) = arg_value(&args, i) else {
            eprintln!("--config membutuhkan nama file");
            std::process::exit(2);
        };
        match load_config(&path, &reg) {
            Ok(v) => inbounds = v,
            Err(e) => {
                eprintln!("config {path}: {e}");
                std::process::exit(2);
            }
        }
        // Outbound + routing rules (subset sing-box). Config tanpa
        // outbounds -> direct semua (perilaku lama).
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                let router = onering_rs::server::outbound::Router::from_config(&v);
                onering_rs::server::outbound::set_router(router);
                eprintln!("[outbound] router dimuat dari {path}");
            }
        }
    } else {
        // Argumen sederhana: --vless-port, --path, --uuid, --trojan-port, --password,
        // --vmess-port.
        let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| arg_value(&args, i));
        let path = get("--path").unwrap_or_else(|| "/".into());
        if let (Some(port), Some(uuid)) = (get("--vless-port"), get("--uuid")) {
            inbounds.push(Inbound::Ws(WsInbound {
                tag: "vless".into(),
                listen: format!("0.0.0.0:{port}"),
                path: path.clone(),
                max_early_data: 0,
                early_data_header: "Sec-WebSocket-Protocol".into(),
                proto: WsProto::Vless { users: vec![(get("--name").unwrap_or_default(), uuid)] },
                counters: counter_for(&reg, "vless"),
                stats: reg.clone(),
            }));
        }
        if let (Some(port), Some(pw)) = (get("--trojan-port"), get("--password")) {
            inbounds.push(Inbound::Ws(WsInbound {
                tag: "trojan".into(),
                listen: format!("0.0.0.0:{port}"),
                path: path.clone(),
                max_early_data: 0,
                early_data_header: "Sec-WebSocket-Protocol".into(),
                proto: WsProto::Trojan { users: vec![(get("--name").unwrap_or_default(), pw)] },
                counters: counter_for(&reg, "trojan"),
                stats: reg.clone(),
            }));
        }
        if let (Some(port), Some(uuid)) = (get("--vmess-port"), get("--uuid")) {
            inbounds.push(Inbound::Ws(WsInbound {
                tag: "vmess".into(),
                listen: format!("0.0.0.0:{port}"),
                path: path.clone(),
                max_early_data: 0,
                early_data_header: "Sec-WebSocket-Protocol".into(),
                proto: WsProto::Vmess { users: vec![(get("--name").unwrap_or_default(), uuid)] },
                counters: counter_for(&reg, "vmess"),
                stats: reg.clone(),
            }));
        }
        if let (Some(port), Some(uuid)) = (get("--vless-grpc-port"), get("--uuid")) {
            let svc = get("--grpc-service").unwrap_or_else(|| "id-1-vless-grpc".into());
            inbounds.push(Inbound::Grpc(GrpcInbound {
                tag: "vless-grpc".into(),
                listen: format!("0.0.0.0:{port}"),
                service_name: svc,
                proto: WsProto::Vless { users: vec![(get("--name").unwrap_or_default(), uuid)] },
                counters: counter_for(&reg, "vless-grpc"),
                stats: reg.clone(),
            }));
        }
        if let (Some(port), Some(pw)) = (get("--trojan-grpc-port"), get("--password")) {
            let svc = get("--grpc-service").unwrap_or_else(|| "id-1-trojan-grpc".into());
            inbounds.push(Inbound::Grpc(GrpcInbound {
                tag: "trojan-grpc".into(),
                listen: format!("0.0.0.0:{port}"),
                service_name: svc,
                proto: WsProto::Trojan { users: vec![(get("--name").unwrap_or_default(), pw)] },
                counters: counter_for(&reg, "trojan-grpc"),
                stats: reg.clone(),
            }));
        }
        if let (Some(port), Some(uuid)) = (get("--vmess-grpc-port"), get("--uuid")) {
            let svc = get("--grpc-service").unwrap_or_else(|| "id-1-vmess-grpc".into());
            inbounds.push(Inbound::Grpc(GrpcInbound {
                tag: "vmess-grpc".into(),
                listen: format!("0.0.0.0:{port}"),
                service_name: svc,
                proto: WsProto::Vmess { users: vec![(get("--name").unwrap_or_default(), uuid)] },
                counters: counter_for(&reg, "vmess-grpc"),
                stats: reg.clone(),
            }));
        }
    }

    if inbounds.is_empty() {
        eprintln!("Tidak ada inbound. Pakai --config <file> atau --vless-port/--uuid/--path.");
        std::process::exit(2);
    }

    let mut handles = Vec::new();
    // Stats: --stats <addr> menang; kalau tidak, ambil dari config
    // experimental.v2ray_api.listen (format sing-box).
    let stats_listen = args
        .iter()
        .position(|a| a == "--stats")
        .and_then(|i| arg_value(&args, i))
        .or_else(|| {
            args.iter()
                .position(|a| a == "--config")
                .and_then(|i| arg_value(&args, i))
                .and_then(|p| {
                    std::fs::read_to_string(p)
                        .ok()
                        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                        .and_then(|v| {
                            v.get("experimental")?
                                .get("v2ray_api")?
                                .get("listen")?
                                .as_str()
                                .map(|s| s.to_string())
                        })
                })
        });
    if let Some(listen) = stats_listen {
        let reg = reg.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = run_stats_api(listen, reg).await {
                eprintln!("[stats] berhenti: {e}");
            }
        }));
    }

    // Agent HTTP API (port 3030) — pengelolaan oleh panel bot. Aktif bila
    // `--api <addr>` atau `--api-key <key>` diberikan.
    let api_opt = args.iter().position(|a| a == "--api");
    let api_key_arg = args
        .iter()
        .position(|a| a == "--api-key")
        .and_then(|i| arg_value(&args, i));
    if api_opt.is_some() || api_key_arg.is_some() {
        let listen = api_opt
            .and_then(|i| arg_value(&args, i))
            .unwrap_or_else(|| "127.0.0.1:3030".into());
        let key = api_key_arg.unwrap_or_else(api_key_from_file);
        // Kunci kosong/pendek membuat /api/exec (yang bisa restart service)
        // terbuka: tolak start daripada jalan tanpa autentikasi.
        if key.len() < 16 {
            eprintln!("[api] FATAL: API key terlalu pendek ({} byte); minimal 16", key.len());
            std::process::exit(1);
        }
        let cfg = onering_rs::server::api::ApiConfig {
            listen,
            api_key: key,
            allow_service: !args.iter().any(|a| a == "--api-no-service"),
            allow_reboot: !args.iter().any(|a| a == "--api-no-reboot"),
        };
        handles.push(tokio::spawn(async move {
            if let Err(e) = onering_rs::server::api::run_api(cfg).await {
                eprintln!("[api] berhenti: {e}");
            }
        }));
    }

    // Log akses (deteksi IP online oleh bot): --log, lalu log.output di config.
    let log_path = args
        .iter()
        .position(|a| a == "--log")
        .and_then(|i| arg_value(&args, i))
        .or_else(|| {
            args.iter()
                .position(|a| a == "--config")
                .and_then(|i| arg_value(&args, i))
                .and_then(|p| {
                    std::fs::read_to_string(p)
                        .ok()
                        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                        .and_then(|v| {
                            v.get("log")?
                                .get("output")?
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string())
                        })
                })
        });
    if let Some(p) = log_path {
        onering_rs::server::access_log::set_log_path(Some(p));
    }
    // Inbound gagal bind = fatal. Sebelumnya error hanya ditulis ke log dan
    // proses tetap "hidup" (Restart=on-failure tidak pernah aktif), padahal
    // tidak ada port yang melayani.
    let mut inbound_tasks = Vec::new();
    for inb in inbounds {
        inbound_tasks.push(tokio::spawn(async move {
            match inb {
                Inbound::Ws(w) => {
                    let tag = w.tag.clone();
                    if let Err(e) = run_ws_inbound(w).await {
                        eprintln!("[{tag}] berhenti: {e}");
                        std::process::exit(1);
                    }
                }
                Inbound::Grpc(g) => {
                    let tag = g.tag.clone();
                    if let Err(e) = run_grpc_inbound(g).await {
                        eprintln!("[{tag}] berhenti: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }));
    }
    // Tetap hidup selama masih ada inbound; kalau sebuah inbound keluar tanpa
    // exit(1) (tidak seharusnya), proses ikut berhenti.
    for h in inbound_tasks {
        let _ = h.await;
    }
    for h in handles {
        let _ = h.await;
    }
}

/// Kunci API tanpa `--api-key`: baca `.server.key` milik api-server.js lama
/// (supaya server yang sudah terdaftar di panel tidak perlu diubah), atau
/// buat baru (UUID) dan simpan ke file itu.
fn api_key_from_file() -> String {
    const PATH: &str = "/root/api/.server.key";
    if let Ok(s) = std::fs::read_to_string(PATH) {
        let k = s.trim().to_string();
        if k.len() > 10 {
            print_key_box(&k, &format!("{PATH} (lama, sama dengan api-server.js)"));
            return k;
        }
    }
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let key = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_be_bytes([b[4], b[5]]),
        u16::from_be_bytes([b[6], b[7]]),
        u16::from_be_bytes([b[8], b[9]]),
        u64::from_be_bytes([0, 0, b[10], b[11], b[12], b[13], b[14], b[15]])
    );
    if let Some(dir) = std::path::Path::new(PATH).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match std::fs::write(PATH, &key) {
        Ok(_) => {
            // Mode 600: kunci ini memberi akses restart service + tulis file.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(PATH) {
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
            }
            eprintln!("[api] API key baru dibuat di {PATH}");
            print_key_box(&key, PATH);
        }
        Err(_) => {
            eprintln!("[api] gagal menulis {PATH} — key hanya tampil di log:");
            print_key_box(&key, PATH);
        }
    }
    key
}

/// Tampilkan key di log dengan kotak yang sama seperti api-server.js (PM2),
/// supaya admin tahu nilai mana yang harus dimasukkan ke panel.
fn print_key_box(key: &str, source: &str) {
    eprintln!("╔══════════════════════════════════════════════╗");
    eprintln!("║        🔑 SERVER API KEY (BARU/LAMA)        ║");
    eprintln!("╠══════════════════════════════════════════════╣");
    eprintln!("║  API_KEY = {key}  ║");
    eprintln!("║                                              ║");
    eprintln!("║  Masukkan key ini ke panel bot:              ║");
    eprintln!("║  Server → Edit → API Key                     ║");
    eprintln!("╚══════════════════════════════════════════════╝");
    eprintln!("[api] sumber key: {source}");
}

/// Nilai sebuah flag: hanya argumen berikutnya yang BUKAN flag lain.
/// `sing-box check -c <file>`: validasi config tanpa bind port.
fn run_check(path: &str) -> i32 {
    onering_rs::server::check::run(path, false)
}

fn arg_value(args: &[String], i: usize) -> Option<String> {
    args.get(i + 1).filter(|v| !v.starts_with('-')).cloned()
}

/// Terima juga gaya argumen sing-box (`sing-box -D /var/lib/sing-box run -c config`).
///
/// Panel/instalasi memanggil binary sebagai `<bin> -D <dir> run -c <file>`; kita
/// buang `run` dan `-D <dir>` (tidak butuh working dir), lalu `-c` dibaca
/// sebagai `--config`. Hanya `-c`/`-D` yang diubah; nilai flag lain tidak boleh
/// ikut tertelan (`-D --config x` harus tetap mendapat `--config x`).
fn normalize_args(args: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "run" => i += 1,
            "-D" | "--directory" => {
                if arg_value(&args, i).is_some() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "-c" => {
                if let Some(v) = arg_value(&args, i) {
                    out.push("--config".into());
                    out.push(v);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            a => {
                out.push(a.to_string());
                i += 1;
            }
        }
    }
    out
}

/// Parser config JSON minimal (tanpa serde): cukup untuk inbound WS/gRPC.
fn load_config(path: &str, reg: &Registry) -> Result<Vec<Inbound>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("json: {e}"))?;
    let arr = v
        .get("inbounds")
        .and_then(|x| x.as_array())
        .ok_or("field 'inbounds' hilang")?;
    let mut out = Vec::new();
    for inb in arr {
        let ty = inb.get("type").and_then(|x| x.as_str()).unwrap_or("");
        // Tag dari config dipakai untuk nama stat (sing-box/xray memakai tag
        // inbound, mis. "vlessgrpc-in"). Fallback: tipe protokol.
        let tag = inb
            .get("tag")
            .and_then(|x| x.as_str())
            .unwrap_or(ty)
            .to_string();
        // Port wajib 1..=65535. Dulu nilai hilang/string/>65535 diam-diam jadi
        // 0 (port acak) atau terpotong ke u16.
        let raw_port = inb.get("listen_port").cloned().unwrap_or(serde_json::Value::Null);
        let port: u16 = match raw_port.as_u64() {
            Some(p) if (1..=65535).contains(&p) => p as u16,
            _ => {
                eprintln!("[config] {tag} ({ty}): listen_port {raw_port} tidak valid (1-65535) — dilewati");
                continue;
            }
        };
        let listen = inb
            .get("listen")
            .and_then(|x| x.as_str())
            .unwrap_or("0.0.0.0");
        // Server ini hanya mendukung WS + gRPC. Tanpa `transport`, sing-box
        // berarti TCP polos yang tidak didukung — jangan diam-diam jadi WS.
        let Some(transport) = inb.get("transport") else {
            eprintln!("[config] {tag} ({ty}): tanpa 'transport' (TCP polos tidak didukung) — dilewati");
            continue;
        };
        let ttype = transport
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if ttype != "ws" && ttype != "grpc" {
            eprintln!("[config] {tag} ({ty}): transport '{ttype}' tidak didukung — dilewati");
            continue;
        }
        // Satu listener per inbound: dua inbound di alamat yang sama tidak
        // mungkin bind (yang kedua akan gagal dan kini mematikan proses).
        let listen_addr = format!("{listen}:{port}");
        let taken = out.iter().any(|i| match i {
            Inbound::Ws(w) => w.listen == listen_addr,
            Inbound::Grpc(g) => g.listen == listen_addr,
        });
        if taken {
            eprintln!("[config] {tag} ({ty}): {listen_addr} sudah dipakai inbound lain — dilewati");
            continue;
        }
        if tag.is_empty() {
            eprintln!("[config] {ty} port {port}: tanpa 'tag' (nama stat bot butuh tag) — dilewati");
            continue;
        }
        if out.iter().any(|i| match i {
            Inbound::Ws(w) => w.tag == tag,
            Inbound::Grpc(g) => g.tag == tag,
        }) {
            eprintln!("[config] {tag} ({ty}): tag duplikat — counter stat akan tercampur, dilewati");
            continue;
        }
        // Semua entri `users` diterima: bot menambah/menghapus akun di sini.
        //
        // `users: []` TETAP dibuka port-nya. Skrip install (termasuk
        // install-singbox-wg.sh) menulis config dengan user kosong dan bot
        // mengisinya belakangan; sing-box tetap bind port meski belum ada akun.
        // Dulu inbound seperti ini dilewati, sehingga instalasi baru tidak
        // mendengarkan satu port pun. Handshake menolak semua kredensial saat
        // daftar kosong, jadi membuka listener tidak melonggarkan auth.
        let users = onering_rs::server::ws::users_of(inb, ty);
        if users.is_empty() {
            eprintln!("[config] {tag} ({ty}): users kosong — port tetap dibuka, semua login ditolak sampai bot menambah user");
        }
        let proto = match ty {
            "vmess" => WsProto::Vmess { users },
            "vless" => WsProto::Vless { users },
            "trojan" => WsProto::Trojan { users },
            _ => {
                eprintln!("[config] {tag}: tipe '{ty}' tidak dikenal — dilewati");
                continue;
            }
        };
        let listen = listen_addr;
        if ttype == "grpc" {
            let service_name = transport
                .get("service_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if service_name.is_empty() {
                eprintln!("[config] {tag} ({ty}): grpc tanpa service_name — dilewati");
                continue;
            }
            let counters = counter_for(reg, &tag);
            out.push(Inbound::Grpc(GrpcInbound {
                tag: tag.clone(),
                listen,
                service_name,
                proto,
                counters,
                stats: reg.clone(),
            }));
        } else {
            let path = transport
                .get("path")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if path.is_empty() {
                eprintln!("[config] {tag} ({ty}): ws tanpa path — dilewati");
                continue;
            }
            let counters = counter_for(reg, &tag);
            // Early data: byte awal protokol dikirim base64 di header WebSocket
            // oleh klien asli (v2rayNG/xray). Core lama mengabaikannya, sehingga
            // klien selain aplikasi kita gagal VMess ("stream tutup sebelum header").
            let max_early_data = transport
                .get("max_early_data")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize;
            let early_data_header = transport
                .get("early_data_header_name")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Sec-WebSocket-Protocol")
                .to_string();
            out.push(Inbound::Ws(WsInbound {
                tag: tag.clone(),
                listen,
                path,
                max_early_data,
                early_data_header,
                proto,
                counters,
                stats: reg.clone(),
            }));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::normalize_args;

    fn n(v: &[&str]) -> Vec<String> {
        normalize_args(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn accepts_singbox_style() {
        assert_eq!(
            n(&["sing-box", "-D", "/var/lib/sing-box", "run", "-c", "/etc/sing-box/config.json"]),
            ["sing-box", "--config", "/etc/sing-box/config.json"]
        );
    }

    #[test]
    fn keeps_our_flags() {
        assert_eq!(
            n(&["onering_server", "--config", "a.json", "--api-key", "k"]),
            ["onering_server", "--config", "a.json", "--api-key", "k"]
        );
    }

    #[test]
    fn does_not_swallow_next_flag() {
        // -D tanpa nilai / -D diikuti flag lain tidak boleh "memakan" flag itu,
        // dan -c tanpa nilai dibuang (main akan menolak config yang kosong).
        assert_eq!(n(&["x", "-D", "--config", "a.json"]), ["x", "--config", "a.json"]);
        assert_eq!(n(&["x", "-c"]), ["x"]);
    }
}
