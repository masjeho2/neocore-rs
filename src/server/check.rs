//! Validasi config sing-box untuk core ini (dipakai `sb-check` dan
//! `sing-box check`): tanpa bind port, hanya membaca JSON.

use std::collections::HashMap;

use serde_json::Value;

#[derive(Default)]
pub struct Report {
    pub ok: Vec<String>,
    pub warn: Vec<String>,
    pub err: Vec<String>,
}

const WS: &str = "ws";
const GRPC: &str = "grpc";

pub fn check(path: &str) -> Result<Report, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("json: {e}"))?;
    let mut r = Report::default();

    let inbounds = v
        .get("inbounds")
        .and_then(|x| x.as_array())
        .ok_or("field 'inbounds' hilang")?;

    let mut tags: HashMap<String, ()> = HashMap::new();
    let mut listens: HashMap<String, ()> = HashMap::new();
    for (idx, inb) in inbounds.iter().enumerate() {
        let ty = inb.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let tag = inb.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let label = if tag.is_empty() {
            format!("#{idx} ({ty})")
        } else {
            format!("{tag} ({ty})")
        };
        if !matches!(ty, "vmess" | "vless" | "trojan") {
            r.err.push(format!("{label}: tipe inbound bukan vmess/vless/trojan"));
            continue;
        }
        if tag.is_empty() {
            r.err.push(format!("{label}: tanpa 'tag' (nama stat bot butuh tag)"));
        } else if tags.insert(tag.to_string(), ()).is_some() {
            r.err.push(format!("{label}: tag ganda"));
        }

        // Port: 1..=65535, angka; core kini menolak yang lain.
        let port = inb.get("listen_port").and_then(|x| x.as_u64());
        match port {
            Some(p) if (1..=65535).contains(&p) => {}
            Some(p) => r.err.push(format!("{label}: listen_port {p} di luar 1-65535")),
            None => r.err.push(format!("{label}: listen_port hilang/bukan angka")),
        }
        let listen = inb.get("listen").and_then(|x| x.as_str()).unwrap_or("0.0.0.0");
        if let Some(p) = port.filter(|p| (1..=65535).contains(p)) {
            if listens.insert(format!("{listen}:{p}"), ()).is_some() {
                r.err.push(format!("{label}: alamat {listen}:{p} dipakai lebih dari satu inbound"));
            }
        }

        let t = inb.get("transport");
        let ttype = match t {
            Some(t) => t.get("type").and_then(|x| x.as_str()).unwrap_or(""),
            // Tanpa transport sing-box = TCP polos; core tidak mendukungnya.
            None => {
                r.err.push(format!("{label}: tanpa 'transport' (TCP polos tidak didukung core)"));
                continue;
            }
        };
        match ttype {
            WS => {
                let p = t.and_then(|x| x.get("path")).and_then(|x| x.as_str()).unwrap_or("");
                if p.is_empty() {
                    r.err.push(format!("{label}: transport ws tanpa 'path'"));
                } else {
                    r.ok.push(format!("{label}: ws {p}"));
                }
            }
            GRPC => {
                let s = t
                    .and_then(|x| x.get("service_name"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if s.is_empty() {
                    r.err.push(format!("{label}: grpc tanpa 'service_name'"));
                } else {
                    r.ok.push(format!("{label}: grpc {s}"));
                }
            }
            other => r.err.push(format!("{label}: transport '{other}' tidak didukung (ws/grpc saja)")),
        }

        let users = inb.get("users").and_then(|x| x.as_array());
        let users = match users {
            Some(u) if !u.is_empty() => u,
            _ => {
                // Config hasil skrip install memang menulis users: []; bot
                // mengisinya setelah server terdaftar. Port tetap dibuka.
                r.warn.push(format!(
                    "{label}: 'users' kosong — port dibuka tapi semua login ditolak sampai bot menambah user"
                ));
                continue;
            }
        };
        for (ui, u) in users.iter().enumerate() {
            let name = u.get("name").and_then(|x| x.as_str()).unwrap_or("");
            if name.is_empty() {
                r.warn.push(format!("{label}: users[{ui}] tanpa 'name' (stat per-user tidak terbaca bot)"));
            }
            match ty {
                "vmess" | "vless" => {
                    let uuid = u
                        .get("uuid")
                        .or_else(|| u.get("id"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    if uuid.is_empty() {
                        r.err.push(format!("{label}: users[{ui}] {name} tanpa uuid"));
                    } else if !valid_uuid(uuid) {
                        // Core menerima UUID canonical maupun 32-hex tanpa strip.
                        r.err.push(format!("{label}: users[{ui}] {name} uuid tidak valid ({uuid})"));
                    }
                }
                "trojan" => {
                    let pw = u.get("password").and_then(|x| x.as_str()).unwrap_or("");
                    if pw.is_empty() {
                        r.err.push(format!("{label}: users[{ui}] {name} tanpa password"));
                    }
                }
                _ => {}
            }
        }
    }

    // Panel kuota membaca user>>>NAME>>>traffic>>>uplink|downlink. User harus ada
    // di users[] inbound (yang kita pakai) — stats.users hanya metadata di panel.
    let stats = v
        .get("experimental")
        .and_then(|e| e.get("v2ray_api"))
        .and_then(|a| a.get("stats"));
    let stats_on = stats
        .and_then(|s| s.get("enabled"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    if !stats_on {
        r.warn.push("experimental.v2ray_api.stats tidak aktif — kuota bot tidak bisa membaca".into());
    }
    // Stats server hanya jalan bila `experimental.v2ray_api.listen` ada.
    match v
        .get("experimental")
        .and_then(|e| e.get("v2ray_api"))
        .and_then(|a| a.get("listen"))
        .and_then(|x| x.as_str())
    {
        Some(l) if !l.is_empty() => r.ok.push(format!("v2ray_api stats di {l}")),
        _ => r.err.push("experimental.v2ray_api.listen tidak ada — server stats tidak akan jalan".into()),
    }
    if let Some(out) = v.get("log").and_then(|l| l.get("output")).and_then(|x| x.as_str()) {
        r.ok.push(format!("log akses -> {out}"));
    } else {
        r.warn.push("log.output tidak ada — IP online tidak terdeteksi".into());
    }

    Ok(r)
}

/// UUID yang diterima core: 36 karakter canonical (8-4-4-4-12) atau 32 hex
/// tanpa strip.
fn valid_uuid(s: &str) -> bool {
    let hex = s.replace('-', "");
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    s.len() == 32
        || (s.len() == 36
            && s.as_bytes()[8] == b'-'
            && s.as_bytes()[13] == b'-'
            && s.as_bytes()[18] == b'-'
            && s.as_bytes()[23] == b'-')
}

/// Cetak laporan lalu kembalikan exit code (0 = bisa dipakai core).
pub fn run(path: &str, strict: bool) -> i32 {
    match check(path) {
        Ok(report) => {
            for line in &report.ok {
                println!("ok   {line}");
            }
            for line in &report.warn {
                println!("warn {line}");
            }
            for line in &report.err {
                println!("ERR  {line}");
            }
            if !report.err.is_empty() || (strict && !report.warn.is_empty()) {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("config {path}: {e}");
            1
        }
    }
}
