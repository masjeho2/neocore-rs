//! Outbound & routing sisi server (subset sing-box).
//!
//! Mendukung:
//! - `direct` — TCP langsung (perilaku lama).
//! - `block`  — tolak koneksi (mis. blokir iklan).
//! - `http`   — dial via proxy HTTP CONNECT (pakai `crate::proxy::Proxy`).
//! - `socks`  — dial via proxy SOCKS5 CONNECT.
//!
//! Routing: `route.rules` dengan `inbound`, `domain_suffix`, `ip_cidr`,
//! `port` -> `outbound`. Rule pertama yang cocok menang; tanpa cocok ->
//! `route.final` (default `direct`).
//!
//! Catatan: proxy HTTP/SOCKS yang didukung adalah proxy yang menerima
//! `CONNECT host:port` (bukan proxy yang hanya forwarding berdasar header).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;
use tokio::net::TcpStream;

use crate::server::proto::Target;
use crate::proxy::Proxy;

/// Satu outbound yang sudah di-parse.
#[derive(Clone, Debug)]
pub enum Outbound {
    Direct,
    Block,
    /// HTTP CONNECT proxy. Addr = "host:port".
    Http(String),
    /// SOCKS5 CONNECT proxy (tanpa auth — cukup untuk proxy LAN).
    Socks(String),
}

impl Outbound {
    pub fn tag(&self) -> &str {
        match self {
            Outbound::Direct => "direct",
            Outbound::Block => "block",
            Outbound::Http(_) => "http",
            Outbound::Socks(_) => "socks",
        }
    }
}

#[derive(Clone, Debug)]
struct Rule {
    /// Inbound tag yang cocok (kosong = semua).
    inbound: Vec<String>,
    /// Domain suffix (contoh: "doubleclick.net" cocok "ads.doubleclick.net").
    domain_suffix: Vec<String>,
    /// IP CIDR (contoh: "10.0.0.0/8").
    ip_cidr: Vec<(std::net::IpAddr, u8)>,
    /// Port tunggal.
    ports: Vec<u16>,
    /// Nama outbound tujuan.
    outbound: String,
}

/// Router outbound: kumpulan outbound + rules.
#[derive(Clone, Debug, Default)]
pub struct Router {
    outbounds: HashMap<String, Outbound>,
    rules: Vec<Rule>,
    /// Tag outbound default kalau tidak ada rule cocok.
    default: String,
}

impl Router {
    /// Router tanpa config: semua direct (perilaku lama).
    pub fn direct_only() -> Self {
        let mut outbounds = HashMap::new();
        outbounds.insert("direct".to_string(), Outbound::Direct);
        Self {
            outbounds,
            rules: Vec::new(),
            default: "direct".to_string(),
        }
    }

    /// Parse dari config JSON gaya sing-box. Field yang tidak dikenal
    /// diabaikan; config tanpa outbounds/rules = direct semua.
    pub fn from_config(cfg: &Value) -> Self {
        let mut outbounds: HashMap<String, Outbound> = HashMap::new();
        outbounds.insert("direct".to_string(), Outbound::Direct);
        outbounds.insert("block".to_string(), Outbound::Block);
        let mut default = "direct".to_string();

        if let Some(arr) = cfg.get("outbounds").and_then(|x| x.as_array()) {
            for ob in arr {
                let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                let ty = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if tag.is_empty() {
                    continue;
                }
                match ty {
                    "direct" | "block" | "dns" => {
                        // direct/block sudah terdaftar; dns (server DNS) belum
                        // diperlukan panel — abaikan sebagai direct.
                        let _ = outbounds.insert(
                            tag.to_string(),
                            if ty == "block" { Outbound::Block } else { Outbound::Direct },
                        );
                    }
                    "http" => {
                        if let (Some(server), Some(port)) = (
                            ob.get("server").and_then(|s| s.as_str()),
                            ob.get("server_port").and_then(|p| p.as_u64()),
                        ) {
                            if (1..=65535).contains(&port) {
                                outbounds.insert(
                                    tag.to_string(),
                                    Outbound::Http(format!("{server}:{port}")),
                                );
                            }
                        }
                    }
                    "socks" => {
                        if let (Some(server), Some(port)) = (
                            ob.get("server").and_then(|s| s.as_str()),
                            ob.get("server_port").and_then(|p| p.as_u64()),
                        ) {
                            if (1..=65535).contains(&port) {
                                outbounds.insert(
                                    tag.to_string(),
                                    Outbound::Socks(format!("{server}:{port}")),
                                );
                            }
                        }
                    }
                    other => {
                        eprintln!("[outbound] {tag}: tipe '{other}' tidak didukung server ini — dilewati");
                    }
                }
            }
        }
        // final = tag outbound pertama yang bukan block, atau "direct".
        if let Some(arr) = cfg.get("outbounds").and_then(|x| x.as_array()) {
            for ob in arr {
                let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                let ty = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if !tag.is_empty() && ty != "block" && outbounds.contains_key(tag) {
                    default = tag.to_string();
                    break;
                }
            }
        }
        if let Some(f) = cfg
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(|f| f.as_str())
        {
            if outbounds.contains_key(f) {
                default = f.to_string();
            }
        }

        let mut rules = Vec::new();
        if let Some(arr) = cfg
            .get("route")
            .and_then(|r| r.get("rules"))
            .and_then(|x| x.as_array())
        {
            for r in arr {
                let outbound = r.get("outbound").and_then(|o| o.as_str()).unwrap_or("");
                if outbound.is_empty() || !outbounds.contains_key(outbound) {
                    continue;
                }
                let inbound = str_array(r.get("inbound"));
                let domain_suffix = str_array(r.get("domain_suffix"));
                let mut ip_cidr = Vec::new();
                if let Some(arr) = r.get("ip_cidr").and_then(|x| x.as_array()) {
                    for c in arr.iter().filter_map(|c| c.as_str()) {
                        if let Some(pair) = parse_cidr(c) {
                            ip_cidr.push(pair);
                        }
                    }
                }
                let ports = r
                    .get("port")
                    .and_then(|p| p.as_u64())
                    .filter(|p| (1..=65535).contains(p))
                    .map(|p| vec![p as u16])
                    .unwrap_or_default();
                if inbound.is_empty()
                    && domain_suffix.is_empty()
                    && ip_cidr.is_empty()
                    && ports.is_empty()
                {
                    continue;
                }
                rules.push(Rule {
                    inbound,
                    domain_suffix,
                    ip_cidr,
                    ports,
                    outbound: outbound.to_string(),
                });
            }
        }

        Self {
            outbounds,
            rules,
            default,
        }
    }
}

/// Router aktif proses ini. Di-set sekali dari `main` setelah config dibaca;
/// sebelum itu (atau bila config tanpa outbounds) `direct_only` dipakai.
static ROUTER: std::sync::OnceLock<Arc<Router>> = std::sync::OnceLock::new();

/// Daftarkan router proses (dipakai sekali dari main).
pub fn set_router(r: Router) {
    let _ = ROUTER.set(Arc::new(r));
}

/// Router aktif: yang terdaftar, atau direct_only (perilaku lama).
pub fn active() -> &'static Arc<Router> {
    ROUTER.get_or_init(|| Arc::new(Router::direct_only()))
}

/// Dial TCP keluar sesuai router aktif. Dipakai titik egress TCP di ws.rs
/// (WS & gRPC memakai handler protokol yang sama).
pub async fn dial_tcp(inbound_tag: &str, target: &Target) -> Result<TcpStream, String> {
    active().dial(active(), inbound_tag, target).await
}

/// Cek routing untuk UDP: `block` menolak; proxy HTTP/SOCKS belum mendukung
/// UDP di core ini -> direct (dengan proteksi egress yang sama).
pub fn route_udp(inbound_tag: &str, target: &Target) -> Result<(), String> {
    let ob = active().route(inbound_tag, target);
    match ob {
        Outbound::Block => Err(format!("target {} diblokir (outbound block)", target.as_dial())),
        _ => Ok(()),
    }
}

impl Router {
    /// Pilih outbound untuk koneksi `inbound_tag` -> `target`.
    pub fn route(&self, inbound_tag: &str, target: &Target) -> &Outbound {
        let dst = target.as_dial();
        let domain = match &target.addr {
            crate::trojan::TargetAddr::Domain(d) => d.as_str(),
            _ => "",
        };
        let port = target.port;
        for r in &self.rules {
            if !r.inbound.is_empty() && !r.inbound.iter().any(|i| i == inbound_tag) {
                continue;
            }
            if !r.domain_suffix.is_empty() {
                let hit = r
                    .domain_suffix
                    .iter()
                    .any(|s| domain.eq_ignore_ascii_case(s) || domain.to_lowercase().ends_with(&format!(".{s}")));
                if !hit {
                    continue;
                }
            }
            if !r.ip_cidr.is_empty() {
                let ip = match &target.addr {
                    crate::trojan::TargetAddr::IPv4(o) => {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], o[3]))
                    }
                    crate::trojan::TargetAddr::IPv6(o) => {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(*o))
                    }
                    crate::trojan::TargetAddr::Domain(_) => {
                        // Rule IP hanya cocok untuk target IP; domain dilewatkan
                        // (resolusi DNS server-side di luar scope subset ini).
                        continue;
                    }
                };
                let hit = r.ip_cidr.iter().any(|(net, bits)| ip_in_cidr(&ip, net, *bits));
                if !hit {
                    continue;
                }
            }
            if !r.ports.is_empty() && !r.ports.contains(&port) {
                continue;
            }
            // Semua field rule yang terisi cocok.
            return self
                .outbounds
                .get(&r.outbound)
                .unwrap_or(&Outbound::Direct);
        }
        self.outbounds.get(&self.default).unwrap_or(&Outbound::Direct)
    }

    /// Dial TCP ke target sesuai hasil routing. `inbound_tag` untuk rule,
    /// `target` tujuan. Proteksi loopback/metadata tetap berlaku untuk
    /// outbound direct.
    pub async fn dial(
        &self,
        arc: &Arc<Self>,
        inbound_tag: &str,
        target: &Target,
    ) -> Result<TcpStream, String> {
        let ob = self.route(inbound_tag, target);
        let dst = target.as_dial();
        match ob {
            Outbound::Block => Err(format!("target {dst} diblokir (outbound block)")),
            Outbound::Direct => direct_dial(target).await,
            Outbound::Http(addr) => {
                let p = Proxy::new(addr.clone());
                p.dial(&dst).await
            }
            Outbound::Socks(addr) => socks_dial(addr, &dst).await,
        }
    }
}

/// Dial direct dengan proteksi loopback/metadata + IPv6 off (perilaku lama).
async fn direct_dial(target: &Target) -> Result<TcpStream, String> {
    if matches!(target.addr, crate::trojan::TargetAddr::IPv6(_)) {
        return Err(format!("ipv6 nonaktif (target {})", target.as_dial()));
    }
    let dst = target.as_dial();
    let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host(&dst).await {
        Ok(it) => it.filter(|a| !egress_denied(&a.ip())).collect(),
        Err(e) => return Err(format!("resolve {dst}: {e}")),
    };
    if addrs.is_empty() {
        return Err(format!("target {dst} dilarang (loopback/metadata)"));
    }
    let mut last = None;
    for a in addrs {
        match TcpStream::connect(a).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => last = Some(format!("connect {a}: {e}")),
        }
    }
    Err(last.unwrap_or_else(|| format!("connect {dst}: gagal")))
}

/// SOCKS5 CONNECT tanpa auth: greet (NO-AUTH), lalu CONNECT host:port.
async fn socks_dial(addr: &str, dst: &str) -> Result<TcpStream, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("dial socks {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    // Greeting: VER=5, NMETHODS=1, METHOD=0 (NO AUTH)
    tcp.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("socks greet: {e}"))?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp)
        .await
        .map_err(|e| format!("socks greet read: {e}"))?;
    if resp[0] != 0x05 || resp[1] != 0x00 {
        return Err(format!("socks method tidak didukung: {:02x}{:02x}", resp[0], resp[1]));
    }
    // Parse host:port (IPv6 di-bracket).
    let (host, port) = split_host_port(dst)?;
    let mut req = vec![0x05, 0x01, 0x00, 0x03];
    req.push(host.len() as u8);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&req)
        .await
        .map_err(|e| format("socks connect".into(), e))?;
    // Reply: VER REP RSV ATYP ADDR(4/16/len) PORT(2)
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)
        .await
        .map_err(|e| format!("socks reply: {e}"))?;
    if head[1] != 0x00 {
        return Err(format!("socks CONNECT gagal (rep={})", head[1]));
    }
    let skip = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l)
                .await
                .map_err(|e| format!("socks reply len: {e}"))?;
            l[0] as usize
        }
        other => return Err(format!("socks atyp tak dikenal: {other}")),
    };
    let mut rest = vec![0u8; skip + 2];
    tcp.read_exact(&mut rest)
        .await
        .map_err(|e| format!("socks reply tail: {e}"))?;
    Ok(tcp)
}

fn format(_a: String, e: std::io::Error) -> String {
    format!("socks connect: {e}")
}

fn split_host_port(dst: &str) -> Result<(&str, u16), String> {
    let (host, port) = dst
        .rsplit_once(':')
        .ok_or_else(|| format!("target {dst} tanpa port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().map_err(|_| format!("port {port} tidak valid"))?;
    Ok((host, port))
}

fn str_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, bits) = s.split_once('/')?;
    let addr: std::net::IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let max = match addr {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    if bits > max {
        return None;
    }
    Some((addr, bits))
}

fn ip_in_cidr(ip: &std::net::IpAddr, net: &std::net::IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(n)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            (u32::from(*a) & mask) == (u32::from(*n) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(n)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            (u128::from(*a) & mask) == (u128::from(*n) & mask)
        }
        _ => false,
    }
}

/// Sama dengan `ws::egress_denied`: tolak loopback/link-local/metadata.
fn egress_denied(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target(domain: &str, port: u16) -> Target {
        Target {
            addr: crate::trojan::TargetAddr::Domain(domain.to_string()),
            port,
        }
    }

    #[test]
    fn direct_only_default() {
        let r = Router::direct_only();
        let ob = r.route("any", &target("example.com", 443));
        assert!(matches!(ob, Outbound::Direct));
    }

    #[test]
    fn parse_http_outbound() {
        let cfg = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "http", "tag": "proxy-http", "server": "10.0.0.1", "server_port": 8080}
            ]
        });
        let r = Router::from_config(&cfg);
        let ob = r.route("x", &target("a.com", 443));
        assert!(matches!(ob, Outbound::Direct));
        assert!(r.outbounds.contains_key("proxy-http"));
    }

    #[test]
    fn rule_domain_suffix() {
        let cfg = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ["doubleclick.net"], "outbound": "block"}
                ]
            }
        });
        let r = Router::from_config(&cfg);
        let ads = r.route("in", &target("ads.doubleclick.net", 443));
        assert!(matches!(ads, Outbound::Block));
        let ok = r.route("in", &target("example.com", 443));
        assert!(matches!(ok, Outbound::Direct));
    }

    #[test]
    fn rule_inbound_and_port() {
        let cfg = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "http", "tag": "via", "server": "10.0.0.9", "server_port": 3128}
            ],
            "route": {
                "rules": [
                    {"inbound": ["game-in"], "port": 7000, "outbound": "via"}
                ]
            }
        });
        let r = Router::from_config(&cfg);
        let hit = r.route("game-in", &target("srv.io", 7000));
        assert!(matches!(hit, Outbound::Http(_)));
        let miss = r.route("other-in", &target("srv.io", 7000));
        assert!(matches!(miss, Outbound::Direct));
        let wrong_port = r.route("game-in", &target("srv.io", 80));
        assert!(matches!(wrong_port, Outbound::Direct));
    }

    #[test]
    fn rule_ip_cidr() {
        let cfg = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"ip_cidr": ["10.0.0.0/8"], "outbound": "block"}
                ]
            }
        });
        let r = Router::from_config(&cfg);
        let t = Target {
            addr: crate::trojan::TargetAddr::IPv4([10, 1, 2, 3]),
            port: 443,
        };
        assert!(matches!(r.route("in", &t), Outbound::Block));
        let t2 = Target {
            addr: crate::trojan::TargetAddr::IPv4([192, 168, 1, 1]),
            port: 443,
        };
        assert!(matches!(r.route("in", &t2), Outbound::Direct));
    }

    #[test]
    fn final_outbound_respected() {
        let cfg = json!({
            "outbounds": [
                {"type": "http", "tag": "proxy", "server": "10.0.0.5", "server_port": 8080},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"final": "proxy"}
        });
        let r = Router::from_config(&cfg);
        assert!(matches!(r.route("x", &target("a.com", 443)), Outbound::Http(_)));
    }

    #[test]
    fn unknown_outbound_type_skipped() {
        let cfg = json!({
            "outbounds": [
                {"type": "wireguard", "tag": "wg"},
                {"type": "direct", "tag": "direct"}
            ]
        });
        let r = Router::from_config(&cfg);
        assert!(matches!(r.route("x", &target("a.com", 443)), Outbound::Direct));
        // wg tidak bisa dirutekan (tidak terdaftar)
        let cfg2 = json!({
            "outbounds": [
                {"type": "wireguard", "tag": "wg"},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {"rules": [{"outbound": "wg"}], "final": "wg"}
        });
        // final "wg" tidak ada di outbounds yang ter-parse -> fallback direct.
        let r2 = Router::from_config(&cfg2);
        assert!(matches!(r2.route("x", &target("a.com", 443)), Outbound::Direct));
    }

    #[test]
    fn cidr_parsing() {
        assert_eq!(parse_cidr("10.0.0.0/8").unwrap().1, 8);
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("nope").is_none());
    }

    #[test]
    fn host_port_split() {
        assert_eq!(split_host_port("example.com:443").unwrap(), ("example.com", 443));
        assert_eq!(split_host_port("[::1]:443").unwrap(), ("::1", 443));
        assert!(split_host_port("example.com").is_err());
    }
}
