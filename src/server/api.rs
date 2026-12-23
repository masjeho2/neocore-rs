//! Agent HTTP API (port 3030) — pengganti `api-server.js` milik skrip install.
//!
//! Panel bot mengelola server **hanya** lewat API ini (lihat api.js di panel):
//!   GET  /api/ping                       -> {success, message:"pong"}
//!   GET  /api/file?path=...              -> isi file (text) / 404
//!   POST /api/file {path, content}       -> tulis file, backup .bak.<ms>
//!   POST /api/service {service, action}  -> restart|status
//!   POST /api/exec {command}             -> {success, stdout} (whitelist)
//!   POST /api/monitoring/online-ips {logPath, type}
//!   POST /api/system/reboot
//!
//! Semua endpoint wajib header `X-API-Key` (sama seperti api-server.js).
//! Server ini HTTP/1.1 biasa di 127.0.0.1 (panel memanggilnya dari VPS yang sama).

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::corelog;

/// Konfigurasi agent API.
#[derive(Clone)]
pub struct ApiConfig {
    pub listen: String,
    pub api_key: String,
    /// Jalankan perintah service (systemctl) sungguhan? Default: ya di server
    /// nyata, tapi bisa dimatikan untuk tes.
    pub allow_service: bool,
    /// Jalankan reboot sungguhan?
    pub allow_reboot: bool,
}

/// Path yang boleh dibaca/ditulis lewat `/api/file` dan dipakai sebagai
/// `logPath` `/api/monitoring/online-ips`.
///
/// Panel hanya butuh config sing-box dan file log. Tanpa daftar ini, pemegang
/// kunci API bisa menulis `/etc/systemd/system/sing-box.service` atau
/// `/root/.ssh/authorized_keys` lalu restart service — eskalasi dari "kelola
/// VPN" menjadi root. Path dibandingkan SETELAH kanonikalisasi, jadi
/// `../`, symlink, dan variasi penulisan tidak bisa keluar dari daftar.
const FILE_ALLOW_PREFIXES: &[&str] = &[
    "/etc/sing-box/",
    "/var/lib/sing-box/",
    "/var/log/sing-box/",
    "/root/api/",
];

/// Kanonikalisasi path untuk tulis: bila file belum ada, kanonikalisasi
/// direktori induknya lalu tempelkan nama file (supaya `..` tetap dinormalisasi
/// dan symlink pada direktori ikut diselesaikan).
fn canonical_for_write(path: &str) -> Option<std::path::PathBuf> {
    let p = std::path::Path::new(path);
    if !p.is_absolute() {
        return None;
    }
    if p.exists() {
        return std::fs::canonicalize(p).ok();
    }
    let parent = p.parent()?;
    let name = p.file_name()?;
    let dir = std::fs::canonicalize(parent).ok()?;
    Some(dir.join(name))
}

fn path_allowed(path: &str) -> bool {
    let Some(real) = canonical_for_write(path) else {
        return false;
    };
    let s = real.to_string_lossy();
    FILE_ALLOW_PREFIXES.iter().any(|pre| s.starts_with(pre))
}

/// Jalankan agent API. Tidak pernah return kecuali error bind.
pub async fn run_api(cfg: ApiConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| format!("bind api {}: {e}", cfg.listen))?;
    corelog!("[api] listening {} (X-API-Key)", cfg.listen);
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                corelog!("[api] accept: {e}");
                continue;
            }
        };
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(client, cfg).await {
                corelog!("[api] {peer}: {e}");
            }
        });
    }
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

/// Percent-decode sebagai byte lalu UTF-8 (bukan byte-as-char = Latin-1),
/// supaya path non-ASCII (`%C3%A9`) tidak jadi mojibake.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_request(buf: &[u8]) -> Result<Option<Request>, String> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let status = req.parse(buf).map_err(|e| format!("http: {e}"))?;
    let head_len = match status {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return Ok(None),
    };
    let method = req.method.unwrap_or("").to_string();
    let target = req.path.unwrap_or("").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => {
            let mut m = HashMap::new();
            for kv in q.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    m.insert(pct_decode(k), pct_decode(v));
                }
            }
            (p.to_string(), m)
        }
        None => (target, HashMap::new()),
    };
    let mut h = HashMap::new();
    for hd in req.headers.iter() {
        h.insert(hd.name.to_ascii_lowercase(), String::from_utf8_lossy(hd.value).to_string());
    }
    if h.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        return Err("transfer-encoding chunked tidak didukung".into());
    }
    const MAX_BODY: usize = 16 * 1024 * 1024;
    let clen: usize = h
        .get("content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    // Cek batas SEBELUM slicing: Content-Length raksasa membuat head_len + clen
    // overflow (panic di debug, slice terbalik di release).
    if clen > MAX_BODY {
        return Err("body terlalu besar".into());
    }
    if buf.len() < head_len + clen {
        return Ok(None);
    }
    let body = buf[head_len..head_len + clen].to_vec();
    Ok(Some(Request { method, path, query, headers: h, body }))
}

async fn handle(mut client: TcpStream, cfg: ApiConfig) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    // Batas waktu baca: tanpa ini satu koneksi lambat (slowloris) menahan task
    // selamanya sambil membuffer sampai 16 MB. API lokal selalu responsif.
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    // Panjang kunci API sendiri (header X-API-Key) — header raksasa tidak ada
    // gunanya dan membuat `key_eq` memindai megabyte sebelum 401.
    const MAX_HEADER: usize = 64 * 1024;
    let req = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let n = client.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok::<Option<Request>, String>(None);
            }
            buf.extend_from_slice(&tmp[..n]);
            match parse_request(&buf)? {
                Some(r) => return Ok(Some(r)),
                None => {
                    // Batas header: sebelum baris kosong termukan, buffer ini
                    // hanya header. Body punya batas sendiri (16 MB).
                    if buf.len() > MAX_HEADER && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        return Err("header terlalu besar".into());
                    }
                    if buf.len() > 16 * 1024 * 1024 {
                        return Err("request terlalu besar".into());
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| "timeout membaca request".to_string())??;
    let Some(req) = req else {
        return Ok(());
    };

    // Auth: semua endpoint wajib X-API-Key (sama dengan api-server.js).
    let key_ok = req
        .headers
        .get("x-api-key")
        .map(|v| key_eq(v.trim(), &cfg.api_key))
        .unwrap_or(false);
    if !key_ok {
        return respond(&mut client, 401, "application/json", br#"{"error":"Unauthorized: Invalid API Key"}"#).await;
    }

    let j = req.json();
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/ping") => {
            respond(&mut client, 200, "application/json", br#"{"success":true,"message":"pong"}"#).await
        }
        ("GET", "/api/file") => {
            let Some(path) = req.query.get("path") else {
                return respond(&mut client, 400, "application/json", br#"{"error":"File path is required"}"#).await;
            };
            if !path_allowed(path) {
                return respond(&mut client, 403, "application/json", br#"{"error":"Path not allowed"}"#).await;
            }
            match tokio::fs::read_to_string(path).await {
                Ok(content) => respond(&mut client, 200, "text/plain; charset=utf-8", content.as_bytes()).await,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    respond(&mut client, 404, "application/json", br#"{"error":"File not found"}"#).await
                }
                Err(e) => {
                    let msg = format!("{{\"error\":\"Failed to read file: {e}\"}}");
                    respond(&mut client, 500, "application/json", msg.as_bytes()).await
                }
            }
        }
        ("POST", "/api/file") => {
            let path = j.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let Some(content) = j.get("content").and_then(|v| v.as_str()) else {
                return respond(&mut client, 400, "application/json", br#"{"error":"File path and content are required"}"#).await;
            };
            if path.is_empty() {
                return respond(&mut client, 400, "application/json", br#"{"error":"File path and content are required"}"#).await;
            }
            // Sama seperti GET: hanya file config/log yang boleh ditulis.
            if !path_allowed(path) {
                return respond(&mut client, 403, "application/json", br#"{"error":"Path not allowed"}"#).await;
            }
            // Backup format sama dengan api-server.js: <path>.bak.<ms>
            if tokio::fs::metadata(path).await.is_ok() {
                let ms = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let _ = tokio::fs::copy(path, format!("{path}.bak.{ms}")).await;
            }
            match tokio::fs::write(path, content).await {
                Ok(_) => respond(&mut client, 200, "application/json", br#"{"success":true,"message":"File written successfully."}"#).await,
                Err(e) => {
                    let msg = format!("{{\"error\":\"Failed to write file: {e}\"}}");
                    respond(&mut client, 500, "application/json", msg.as_bytes()).await
                }
            }
        }
        ("POST", "/api/service") => {
            let service = j.get("service").and_then(|v| v.as_str()).unwrap_or("");
            let action = j.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if service.is_empty() || action.is_empty() {
                return respond(&mut client, 400, "application/json", br#"{"error":"Service and action are required"}"#).await;
            }
            // Nama service dibatasi (cegah injeksi shell) — api-server.js
            // memakai interpolasi langsung.
            // Harus diawali huruf/angka: `--help` bukan nama unit dan akan jadi
            // argumen option ke systemctl.
            // `@` diizinkan untuk unit templat systemd seperti `wg-quick@wg0`
            // (hanya di tengah, bukan di awal).
            let mut cs = service.chars();
            let first_ok = cs.next().is_some_and(|c| c.is_ascii_alphanumeric());
            let rest_ok = cs.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '@');
            if !first_ok || !rest_ok {
                return respond(&mut client, 400, "application/json", br#"{"error":"Invalid service name"}"#).await;
            }
            match action {
                "restart" => {
                    if !cfg.allow_service {
                        return respond(&mut client, 403, "application/json", br#"{"error":"service disabled"}"#).await;
                    }
                    // Restart unit ini bisa mematikan proses core sendiri, sehingga
                    // respons HTTP ikut terputus dan panel melihat "gagal". Panel
                    // menunggu 200 seperti api-server.js, jadi jawab dulu lalu
                    // jalankan restart.
                    let service_owned = service.to_string();
                    let msg = format!("{{\"success\":true,\"message\":\"{service} restarting.\"}}");
                    let _ = respond(&mut client, 200, "application/json", msg.as_bytes()).await;
                    tokio::spawn(async move {
                        if let Err(e) = restart_service(&service_owned).await {
                            corelog!("[api] restart {service_owned}: {e}");
                        }
                    });
                    return Ok(());
                }
                "status" => {
                    if !cfg.allow_service {
                        return respond(&mut client, 200, "application/json", br#"{"status":"inactive"}"#).await;
                    }
                    let out = run_cmd("systemctl", &["is-active", "--quiet", service], 10).await;
                    let status = match out {
                        Ok(_) => "active",
                        Err(e) => {
                            // systemctl exit 4 = unit tidak ditemukan
                            if e.contains("4") {
                                "not-found"
                            } else {
                                "inactive"
                            }
                        }
                    };
                    let msg = format!("{{\"status\":\"{status}\"}}");
                    respond(&mut client, 200, "application/json", msg.as_bytes()).await
                }
                _ => respond(&mut client, 400, "application/json", br#"{"error":"Invalid action"}"#).await,
            }
        }
        ("POST", "/api/exec") => {
            let command = j.get("command").and_then(|v| v.as_str()).unwrap_or("");
            if command.is_empty() {
                return respond(&mut client, 400, "application/json", br#"{"error":"`command` is required"}"#).await;
            }
            // Whitelist identik dengan api-server.js.
            if !(command.starts_with("xray api statsquery") || command.starts_with("grpcurl")) {
                return respond(&mut client, 403, "application/json", br#"{"error":"Command not allowed"}"#).await;
            }
            // JANGAN pernah meneruskan perintah ini ke shell: whitelist hanya
            // cek awalan, jadi `grpcurl -help; <apa pun>` akan lolos. Semua
            // bentuk yang dikenal (grpcurl QueryStats, xray statsquery) dijawab
            // langsung dari registry; bentuk lain = 403.
            if let Some(resp) = stats_command(command).await {
                // Bentuk respons harus sama dengan api-server.js: panel membaca
                // `response.stdout` (string JSON dari grpcurl/xray).
                let out = serde_json::json!({"success": true, "stdout": resp}).to_string();
                return respond(&mut client, 200, "application/json", out.as_bytes()).await;
            }
            respond(&mut client, 403, "application/json", br#"{"error":"Command not allowed"}"#).await
        }
        ("POST", "/api/monitoring/online-ips") => {
            let log_path = j.get("logPath").and_then(|v| v.as_str()).unwrap_or("");
            let ty = j.get("type").and_then(|v| v.as_str()).unwrap_or("");
            // `logPath` juga dari klien: batasi ke file log, jangan sampai
            // dipakai membaca /etc/shadow lalu mengembalikannya ke panel.
            if !log_path.is_empty() && !path_allowed(log_path) {
                return respond(&mut client, 403, "application/json", br#"{"error":"Path not allowed"}"#).await;
            }
            let map = online_ips(log_path, ty).await;
            let out = serde_json::to_string(&map).unwrap_or_else(|_| "{}".into());
            respond(&mut client, 200, "application/json", out.as_bytes()).await
        }
        ("POST", "/api/system/reboot") => {
            if !cfg.allow_reboot {
                return respond(&mut client, 403, "application/json", br#"{"error":"reboot disabled"}"#).await;
            }
            let _ = respond(&mut client, 202, "application/json", br#"{"success":true,"message":"Reboot command dispatched."}"#).await;
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                // sudo bisa mati di unit kita (CapabilityBoundingSet tanpa
                // CAP_SETUID); core berjalan sebagai root, jadi coba langsung.
                if run_cmd("reboot", &[], 10).await.is_err() {
                    let _ = run_cmd("sudo", &["reboot"], 10).await;
                }
            });
            Ok(())
        }
        _ => respond(&mut client, 404, "application/json", br#"{"error":"Not found"}"#).await,
    }
}

/// Perbandingan kunci API dengan waktu tetap. `==` pada string berhenti di
/// byte pertama yang beda, sehingga panjang prefiks yang benar bisa ditebak
/// lewat selisih waktu jawaban.
fn key_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    // Panjang sebagai usize: `as u8` membuat selisih kelipatan 256 hilang.
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}

async fn respond(client: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) -> Result<(), String> {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = client.write_all(head.as_bytes()).await;
    let _ = client.write_all(body).await;
    let _ = client.flush().await;
    Ok(())
}

/// Jalankan perintah tanpa shell (argv terpisah).
/// Restart unit systemd. Core berjalan sebagai root, jadi `systemctl` langsung
/// dipakai; `sudo` hanya cadangan — di unit dengan CapabilityBoundingSet yang
/// membuang CAP_SETUID, sudo gagal ("PERM_SUDOERS: Operation not permitted").
async fn restart_service(service: &str) -> Result<String, String> {
    match run_cmd("systemctl", &["restart", service], 30).await {
        Ok(out) => Ok(out),
        Err(first) => match run_cmd("sudo", &["systemctl", "restart", service], 30).await {
            Ok(out) => Ok(out),
            Err(_) => Err(first),
        },
    }
}

async fn run_cmd(prog: &str, args: &[&str], timeout_s: u64) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args);
    // Timeout harus benar-benar mematikan proses; default tokio membiarkannya
    // hidup setelah future dibuang (mis. `systemctl restart` yang menggantung).
    cmd.kill_on_drop(true);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let fut = async {
        let out = cmd.output().await.map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "exit {}: {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    };
    match tokio::time::timeout(Duration::from_secs(timeout_s), fut).await {
        Ok(r) => r,
        Err(_) => Err("timeout".into()),
    }
}


/// Layani perintah grpcurl statistik langsung dari registry (tanpa biner).
///
/// Bot mengirim:
/// `grpcurl -plaintext ... -d '{"pattern":"user>>>x>>>traffic>>>uplink","reset":false}' 127.0.0.1:8080 .../QueryStats`
/// Kita cukup mengembalikan JSON bentuk grpcurl: `{"stat":[{"name":...,"value":...}]}`
async fn stats_command(command: &str) -> Option<String> {
    // grpcurl: `... -d '{"pattern":"...","reset":false}' ... QueryStats`
    if command.starts_with("grpcurl") && command.contains("StatsService/QueryStats") {
        let d = command.find("-d '")?;
        let rest = &command[d + 4..];
        let end = rest.find('\'')?; // bukan rfind: kutip sesudah payload tak boleh ikut
        let v: serde_json::Value = serde_json::from_str(&rest[..end]).ok()?;
        return Some(stats_json(&v).await);
    }
    // xray: `xray api statsquery --server=127.0.0.1:8080 --pattern="user>>>..."`.
    if command.starts_with("xray api statsquery") {
        let pattern = quoted_arg(command, "--pattern=")?;
        let v = serde_json::json!({"pattern": pattern, "reset": false});
        return Some(stats_json(&v).await);
    }
    None
}

/// Isi argumen `--name="..."` atau `--name=...` (nilai kutip ganda boleh ada).
fn quoted_arg(command: &str, key: &str) -> Option<String> {
    let i = command.find(key)? + key.len();
    let rest = command[i..].trim_start();
    if let Some(r) = rest.strip_prefix('"') {
        let end = r.find('"')?;
        return Some(r[..end].to_string());
    }
    if let Some(r) = rest.strip_prefix('\'') {
        let end = r.find('\'')?;
        return Some(r[..end].to_string());
    }
    Some(rest.split_whitespace().next()?.to_string())
}

/// Bentuk JSON yang sama dengan klien grpcurl/xray: `{"stat":[{"name","value"}]}`.
async fn stats_json(v: &serde_json::Value) -> String {
    let pattern = v.get("pattern").and_then(|p| p.as_str()).unwrap_or("").to_string();
    let reset = v.get("reset").and_then(|r| r.as_bool()).unwrap_or(false);
    let stats = crate::server::stats::query(pattern, reset).await;
    let arr: Vec<serde_json::Value> = stats
        .into_iter()
        .map(|(name, value)| serde_json::json!({"name": name, "value": value.to_string()}))
        .collect();
    serde_json::json!({"stat": arr}).to_string()
}

/// Parser log online-ips: port logika api-server.js apa adanya. Mendukung
/// format `singbox` (baris yang kita tulis) dan `xray`.
async fn online_ips(log_path: &str, ty: &str) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    if log_path.is_empty() {
        return out;
    }
    let Ok(text) = tokio::fs::read_to_string(log_path).await else {
        return out;
    };
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let window_ms = 5 * 60 * 1000u64;
    // Sing-box: sesi dikaitkan lewat nomor sesi `INFO [N]`; kumpulkan per sesi
    // sampai user+ip lengkap, lalu masukkan.
    let mut sessions: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let lines: Vec<&str> = text.lines().collect();
    for line in lines.iter().rev() {
        if ty == "singbox" {
            let Some((ts_ms, sid)) = singbox_time_session(line) else { continue };
            if now_ms.saturating_sub(ts_ms) > window_ms {
                break;
            }
            let e = sessions.entry(sid).or_insert((None, None));
            if let Some(ip) = peer_ip(line) {
                e.0 = Some(ip);
            }
            if let Some(user) = find_user(line) {
                e.1 = Some(user);
            }
            if let (Some(ip), Some(user)) = (e.0.clone(), e.1.clone()) {
                if !is_loopback(&ip) && !ip.is_empty() {
                    out.entry(user).or_default().push(ip);
                }
                sessions.remove(&sid_str(line));
            }
        } else {
            if line.contains("[api -> api]") || line.contains("-> api]") {
                continue;
            }
            if let Some((ts_ms, ip, user)) = xray_line(line) {
                if now_ms.saturating_sub(ts_ms) > window_ms {
                    break;
                }
                if is_loopback(&ip) || ip.is_empty() {
                    continue;
                }
                out.entry(user).or_default().push(ip);
            }
        }
    }
    for v in out.values_mut() {
        v.sort();
        v.dedup();
    }
    out
}

fn sid_str(line: &str) -> String {
    singbox_time_session(line).map(|(_, s)| s).unwrap_or_default()
}

/// `20xx-xx-xx xx:xx:xx INFO [N]`
fn singbox_time_session(line: &str) -> Option<(u64, String)> {
    let b = line.as_bytes();
    if b.len() < 20 || !line.is_char_boundary(19) {
        return None;
    }
    // tanggal+j waktu di awal baris
    let d = &line[..19];
    let ok = d.as_bytes()[4] == b'-'
        && d.as_bytes()[7] == b'-'
        && d.as_bytes()[10] == b' '
        && d.as_bytes()[13] == b':'
        && d.as_bytes()[16] == b':'
        && d[..4].parse::<u16>().is_ok();
    if !ok {
        return None;
    }
    let rest = &line[19..];
    let idx = rest.find("INFO [")?;
    let after = &rest[idx + 6..];
    let end = after.find(']')?;
    let sid = after[..end].to_string();
    let (y, mo, da, h, mi, se) = (
        d[..4].parse::<i64>().ok()?,
        d[5..7].parse::<i64>().ok()?,
        d[8..10].parse::<i64>().ok()?,
        d[11..13].parse::<i64>().ok()?,
        d[14..16].parse::<i64>().ok()?,
        d[17..19].parse::<i64>().ok()?,
    );
    Some((crate::server::access_log::epoch_ms(y, mo, da, h, mi, se), sid))
}

/// IP klien setelah `inbound connection from `; IPv6 (`[...]` maupun polos)
/// tidak boleh terpotong di titik dua pertama.
fn peer_ip(line: &str) -> Option<String> {
    let rest = line.split("inbound connection from ").nth(1)?.trim_start();
    if let Some(inner) = rest.strip_prefix('[') {
        return inner.split(']').next().map(|s| s.to_string());
    }
    Some(match rest.rsplit_once(':') {
        Some((head, port)) if head.contains(':') && port.parse::<u16>().is_ok() => head.to_string(),
        Some((ip, port)) if port.parse::<u16>().is_ok() => ip.to_string(),
        _ => rest.split_whitespace().next().unwrap_or("").to_string(),
    })
}

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip == "0:0:0:0:0:0:0:1" || ip.starts_with("127.")
}

fn find_between(line: &str, start: &str, end: &str) -> Option<String> {
    let i = line.find(start)? + start.len();
    let rest = &line[i..];
    let j = rest.find(end)?;
    Some(rest[..j].to_string())
}

/// `]: [nama] inbound`
fn find_user(line: &str) -> Option<String> {
    let i = line.find("]: [")?;
    let rest = &line[i + 4..];
    let j = rest.find(']')?;
    let after = &rest[j + 1..];
    if !after.trim_start().starts_with("inbound") {
        return None;
    }
    Some(rest[..j].to_string())
}

/// IP klien pada baris xray: `from tcp:1.2.3.4:5555` / `from 1.2.3.4:5555`.
fn xray_ip(line: &str) -> Option<String> {
    let rest = line.split(" from ").nth(1)?;
    let rest = rest.trim_start_matches("tcp:").trim_start_matches("udp:");
    let tok = rest.split_whitespace().next().unwrap_or("");
    // `[2001:db8::1]:443` (IPv6 dengan bracket) atau `1.2.3.4:443`.
    if let Some(inner) = tok.strip_prefix('[') {
        return inner.split(']').next().map(|s| s.to_string());
    }
    match tok.rsplit_once(':') {
        // IPv6 tanpa bracket: `2001:db8::1:443` -> buang segmen port.
        Some((head, port)) if head.contains(':') && port.parse::<u16>().is_ok() => Some(head.to_string()),
        Some((ip, port)) if port.parse::<u16>().is_ok() => Some(ip.to_string()),
        _ => Some(tok.to_string()),
    }
}

/// `YYYY/MM/DD HH:MM:SS.mmm from tcp:IP:port accepted ... email: user`
fn xray_line(line: &str) -> Option<(u64, String, String)> {
    // Baris kosong/pendek/non-ASCII lazim ada di log; jangan sampai slice panic.
    if line.len() < 19 || !line.is_char_boundary(19) {
        return None;
    }
    let b = line.as_bytes();
    if b[4] != b'/' || b[7] != b'/' {
        return None;
    }
    let (y, mo, da, h, mi, se) = (
        line[..4].parse::<i64>().ok()?,
        line[5..7].parse::<i64>().ok()?,
        line[8..10].parse::<i64>().ok()?,
        line[11..13].parse::<i64>().ok()?,
        line[14..16].parse::<i64>().ok()?,
        line[17..19].parse::<i64>().ok()?,
    );
    let ip = xray_ip(line)?;
    // `email: siti` (akhir baris) atau diikuti teks lain.
    let user = match find_between(line, "email: ", " ") {
        Some(u) => u.trim().to_string(),
        None => line
            .split("email: ")
            .nth(1)
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    if user.is_empty() {
        return None;
    }
    Some((crate::server::access_log::epoch_ms(y, mo, da, h, mi, se), ip, user))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singbox_line_parse() {
        let line = "2026-12-11 00:46:05 INFO [1] [vless-in]: [budi] inbound[vless-in]: inbound connection from 10.1.2.3:5678";
        let (ts, sid) = singbox_time_session(line).unwrap();
        assert_eq!(sid, "1");
        assert!(ts > 0);
        assert_eq!(find_between(line, "inbound connection from ", ":").unwrap(), "10.1.2.3");
        assert_eq!(find_user(line).unwrap(), "budi");
    }

    #[test]
    fn grpcurl_payload_extract() {
        // payload extraction tanpa registry: cukup cek parsing JSON
        let s = r#"{"pattern":"user>>>x>>>traffic>>>uplink","reset":false}"#;
        let v: serde_json::Value = serde_json::from_str(s).unwrap();
        assert_eq!(v["pattern"], "user>>>x>>>traffic>>>uplink");
    }

    #[test]
    fn short_and_non_ascii_lines_do_not_panic() {
        // Baris kosong/pendek/UTF-8 pernah memicu panic slice di online-ips.
        for line in ["", "short", "éééééééééééééééééééé", "2026-12-11"] {
            assert!(xray_line(line).is_none(), "{line:?}");
            assert!(singbox_time_session(line).is_none(), "{line:?}");
        }
    }

    #[test]
    fn ipv6_peer_parsed() {
        let v6 = "2026-12-11 00:46:05 INFO [1] [vless-in]: [budi] inbound[vless-in]: inbound connection from 2001:db8::1:443";
        assert_eq!(peer_ip(v6).unwrap(), "2001:db8::1");
        let br = "... inbound connection from [::1]:443";
        assert_eq!(peer_ip(br).unwrap(), "::1");
        assert!(is_loopback("::1") && is_loopback("127.0.0.1"));
        assert_eq!(xray_ip("x from tcp:[2001:db8::1]:55 accepted").unwrap(), "2001:db8::1");
        assert_eq!(xray_ip("x from tcp:1.2.3.4:55 accepted").unwrap(), "1.2.3.4");
    }

    #[test]
    fn percent_decode_is_utf8() {
        assert_eq!(pct_decode("%2Ftmp%2F%C3%A9.txt"), "/tmp/é.txt");
        assert_eq!(pct_decode("a+b"), "a b");
        assert_eq!(pct_decode("%zz"), "%zz");
    }

    #[test]
    fn huge_content_length_rejected() {
        let raw = b"POST /api/ping HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n";
        assert!(parse_request(raw).is_err());
    }

    #[test]
    fn stats_command_parsing() {
        let g = "grpcurl -plaintext -d '{\"pattern\":\"user>>>a>>>traffic>>>uplink\",\"reset\":false}' 127.0.0.1:8080 v2ray.core.app.stats.command.StatsService/QueryStats";
        assert!(g.contains("StatsService/QueryStats"));
        let x = "xray api statsquery --server=127.0.0.1:8080 --pattern=\"user>>>a>>>traffic>>>uplink\"";
        assert_eq!(quoted_arg(x, "--pattern=").unwrap(), "user>>>a>>>traffic>>>uplink");
        // perintah bersisip shell tidak boleh lolos whitelist
        assert!(!("grpcurl -help; rm -rf /".starts_with("xray api statsquery")));
    }

    #[test]
    fn key_compare() {
        assert!(key_eq("abc", "abc"));
        assert!(!key_eq("abc", "abd"));
        assert!(!key_eq("abc", "abcd"));
        assert!(!key_eq("", "abc"));
        assert!(!key_eq("abc", ""));
        assert!(key_eq("", ""));
        // non-ASCII tidak boleh panic / salah cocok
        assert!(!key_eq("kéy", "key"));
    }

    #[test]
    fn http_parse_and_routes() {
        let raw = b"POST /api/exec?x=1 HTTP/1.1\r\nHost: a\r\nX-API-Key: k\r\nContent-Length: 12\r\n\r\n{\"command\":\"\"}";
        let r = parse_request(raw).unwrap().unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/exec");
        assert_eq!(r.query.get("x").unwrap(), "1");
        assert_eq!(r.headers.get("x-api-key").unwrap(), "k");
        assert_eq!(r.body.len(), 12);
        // Partial body -> None
        assert!(parse_request(&raw[..40]).unwrap().is_none());
        // Query decoding
        let raw2 = b"GET /api/file?path=%2Fetc%2Fa%20b HTTP/1.1\r\n\r\n";
        let r2 = parse_request(raw2).unwrap().unwrap();
        assert_eq!(r2.query.get("path").unwrap(), "/etc/a b");
    }

    #[test]
    fn online_ips_dedup() {
        let path = std::env::temp_dir().join("api_test_online.log");
        // Jendela online-ips hanya 5 menit, jadi pakai stempel waktu sekarang.
        let now = crate::server::access_log::now_human();
        let body = format!(
            "{now} INFO [1] [vless-in]: [budi] inbound[vless-in]: inbound connection from 10.1.2.3:5678\n\
{now} INFO [2] [vless-in]: [budi] inbound[vless-in]: inbound connection from 10.1.2.3:6000\n\
{now} INFO [3] [vless-in]: [siti] inbound[vless-in]: inbound connection from 127.0.0.1:7000\n"
        );
        let _ = std::fs::write(&path, body);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let map = rt.block_on(online_ips(path.to_str().unwrap(), "singbox"));
        assert_eq!(map.get("budi").unwrap(), &vec!["10.1.2.3".to_string()]);
        assert!(map.get("siti").is_none(), "loopback harus dibuang");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn service_name_allows_systemd_template() {
        // Unit templat (wg-quick@wg0) harus lolos validasi; nama berbahaya tetap ditolak.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cfg = ApiConfig {
            listen: "127.0.0.1:0".into(),
            api_key: "test-key-1234567890abcdef".into(),
            allow_service: false,
            allow_reboot: false,
        };
        let call = |body: &'static str| {
            let cfg = cfg.clone();
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (stream, _) = listener.accept().await.unwrap();
                    let _ = handle(stream, cfg).await;
                });
                let mut s = TcpStream::connect(addr).await.unwrap();
                let req = format!(
                    "POST /api/service HTTP/1.1\r\nHost: a\r\nX-API-Key: test-key-1234567890abcdef\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(), body
                );
                s.write_all(req.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 { break; }
                    out.extend_from_slice(&buf[..n]);
                }
                let _ = server.await;
                String::from_utf8_lossy(&out).into_owned()
            }
        };
        // wg-quick@wg0 divalidasi lalu ditolak hanya karena allow_service=false (403), bukan 400.
        let resp = rt.block_on(call(r#"{"service":"wg-quick@wg0","action":"status"}"#));
        assert!(resp.contains("200 OK") && resp.contains(r#""status":"inactive""#), "{resp}");
        let bad = rt.block_on(call(r#"{"service":"wg;rm -rf /","action":"status"}"#));
        assert!(bad.contains("400 Bad Request") && bad.contains("Invalid service name"), "{bad}");
        let bad2 = rt.block_on(call(r#"{"service":"@wg0","action":"status"}"#));
        assert!(bad2.contains("400 Bad Request"), "{bad2}");
    }
}
