//! Cache DNS + connect TCP tahan packet loss.
//!
//! Masalah yang diperbaiki:
//! - `TcpStream::connect("host:port")` memanggil resolver sistem untuk SETIAP
//!   koneksi baru. Di jaringan bergerak yang lossy (UDP DNS sering hilang),
//!   resolver bisa menunggu 5 detik sebelum fallback — seluruh sesi (TCP
//!   maupun lane UDP baru) ikut tertahan 5 detik.
//! - Domain dengan beberapa A record (mis. CDN / server multi-IP): hanya IP
//!   pertama yang dicoba; kalau IP itu mati/lambat, koneksi gagal walaupun IP
//!   lain sehat.
//! - Resolusi hostname server VPN yang melewati tunnel bisa loop; karena itu
//!   host server di-pin (`pin_target`) sebelum rute TUN aktif.
//!
//! Di sini hasil resolusi disimpan (TTL pendek, 60 s; host yang di-pin lebih
//! panjang) dan semua IP dicoba paralel dengan timeout pendek.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

/// TTL cache DNS biasa.
const DNS_TTL: Duration = Duration::from_secs(60);
/// Batas waktu resolve satu hostname.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Batas waktu TCP connect per alamat.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Jumlah maksimum entri cache.
const MAX_ENTRIES: usize = 64;

#[derive(Clone)]
struct Entry {
    addrs: Vec<SocketAddr>,
    expires: Instant,
    pinned: bool,
}

static CACHE: Mutex<Vec<(String, Entry)>> = Mutex::new(Vec::new());

fn cache_get(host: &str) -> Option<Vec<SocketAddr>> {
    let g = CACHE.lock().ok()?;
    let now = Instant::now();
    g.iter()
        .find(|(h, e)| h == host && e.expires > now)
        .map(|(_, e)| e.addrs.clone())
}

/// Entri kadaluwarsa pun dipakai sebagai fallback saat DNS gagal (jaringan
/// sedang lossy) supaya koneksi baru tidak ikut gagal hanya karena resolver
/// timeout. Termasuk entri pinned (host server VPN): kalau pin sudah lewat
/// TTL dan DNS sistem tidak bisa menjawab (mis. query masuk TUN), IP lama
/// tetap dipakai agar tunnel tidak macet menunggu DNS.
fn cache_get_stale(host: &str) -> Option<Vec<SocketAddr>> {
    let g = CACHE.lock().ok()?;
    g.iter()
        .rev()
        .find(|(h, _e)| h == host)
        .map(|(_, e)| e.addrs.clone())
}

fn cache_put(host: &str, addrs: Vec<SocketAddr>, pinned: bool, ttl: Duration) {
    if addrs.is_empty() {
        return;
    }
    if let Ok(mut g) = CACHE.lock() {
        let now = Instant::now();
        // Entri pinned yang sudah kedaluwarsa tetap disimpan (dipakai sebagai
        // fallback terakhir di cache_get_stale) sampai diganti pin baru atau
        // terbuang karena batas MAX_ENTRIES.
        let was_pinned = g.iter().any(|(h, e)| h == host && e.pinned);
        g.retain(|(h, e)| h != host && (e.expires > now || e.pinned));
        let pinned = pinned || was_pinned;
        if g.len() >= MAX_ENTRIES {
            // Buang entri tidak di-pin paling tua; kalau semua pinned, buang pertama.
            if let Some(pos) = g.iter().position(|(_, e)| !e.pinned) {
                g.remove(pos);
            } else {
                g.remove(0);
            }
        }
        g.push((
            host.to_string(),
            Entry {
                addrs,
                expires: now + ttl,
                pinned,
            },
        ));
    }
}

/// Buang cache DNS yang tidak di-pin (host server yang di-pin tetap).
pub fn clear_dns_cache() {
    if let Ok(mut g) = CACHE.lock() {
        g.retain(|(_, e)| e.pinned);
    }
}

/// Resolve semua IPv4 `host` (tanpa port). DNS timeout dibatasi `DNS_TIMEOUT`.
/// Mengembalikan (host, daftar SocketAddr) dengan IPv4 lebih dulu.
pub async fn resolve_cached(target: &str) -> Result<(String, Vec<SocketAddr>), String> {
    let (host, port) = split_host_port(target)?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok((host, vec![SocketAddr::new(ip, port)]));
    }
    let key = format!("{}:{}", host.to_lowercase(), port);
    if let Some(addrs) = cache_get(&key) {
        return Ok((host, addrs));
    }
    let lookup = format!("{host}:{port}");
    let res = tokio::time::timeout(DNS_TIMEOUT, tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        lookup
            .to_socket_addrs()
            .map(|it| it.collect::<Vec<_>>())
            .ok()
    }))
    .await;
    let mut addrs: Vec<SocketAddr> = match res {
        Ok(Ok(Some(v))) => v,
        _ => Vec::new(),
    };
    if addrs.is_empty() {
        // Fallback: entri lama (kalau ada) supaya sesi tidak gagal total saat
        // DNS timeout sesaat.
        if let Some(stale) = cache_get_stale(&key) {
            return Ok((host, stale));
        }
        return Err(format!("dns {host}: gagal resolve"));
    }
    // IPv4 dulu (server produksi sering tanpa IPv6 global).
    addrs.sort_by_key(|a| if a.is_ipv4() { -1 } else { 1 });
    addrs.dedup();
    cache_put(&key, addrs.clone(), false, DNS_TTL);
    Ok((host, addrs))
}

/// Resolve `target` ("host:port") saat ini dan simpan di cache sebagai pinned
/// (TTL panjang). Dipanggil neo-ui SEBELUM rute TUN aktif supaya core tidak
/// perlu query DNS lagi saat tunnel berjalan (mencegah loop DNS -> TUN).
/// Mengembalikan daftar IPv4 hasil resolusi.
pub fn pin_target(target: &str, ttl: Duration) -> Vec<std::net::Ipv4Addr> {
    let Ok((host, port)) = split_host_port(target) else {
        return Vec::new();
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        cache_put(
            &format!("{}:{}", host.to_lowercase(), port),
            vec![SocketAddr::new(ip, port)],
            true,
            ttl,
        );
        return match ip {
            std::net::IpAddr::V4(v4) => vec![v4],
            std::net::IpAddr::V6(_) => Vec::new(),
        };
    }
    use std::net::ToSocketAddrs;
    let mut addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(_) => Vec::new(),
    };
    let mut v4: Vec<std::net::Ipv4Addr> = Vec::new();
    for a in &addrs {
        if let std::net::IpAddr::V4(v) = a.ip() {
            if !v4.contains(&v) {
                v4.push(v);
            }
        }
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { -1 } else { 1 });
    addrs.dedup();
    if !addrs.is_empty() {
        cache_put(
            &format!("{}:{}", host.to_lowercase(), port),
            addrs,
            true,
            ttl,
        );
    }
    v4
}

/// Pin langsung daftar IP yang sudah diketahui (tanpa query DNS ulang) ke
/// cache core untuk `target` ("host:port"). Dipakai neo-ui saat connect dan
/// oleh watchdog untuk me-refresh pin sebelum TTL habis, sehingga host server
/// VPN tidak pernah jatuh ke resolver sistem saat TUN aktif.
pub fn pin_addrs(target: &str, ips: &[std::net::Ipv4Addr], ttl: Duration) {
    if ips.is_empty() {
        return;
    }
    let Ok((host, port)) = split_host_port(target) else {
        return;
    };
    let addrs: Vec<SocketAddr> = ips
        .iter()
        .map(|ip| SocketAddr::new(std::net::IpAddr::V4(*ip), port))
        .collect();
    cache_put(&format!("{}:{}", host.to_lowercase(), port), addrs, true, ttl);
}

fn split_host_port(target: &str) -> Result<(String, u16), String> {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("alamat tidak valid: {target}"))?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .ok_or_else(|| format!("port tidak valid: {target}"))?;
        return Ok((h.to_string(), port));
    }
    let (h, p) = t
        .rsplit_once(':')
        .ok_or_else(|| format!("alamat tanpa port: {target}"))?;
    let port = p.parse::<u16>().map_err(|_| format!("port tidak valid: {target}"))?;
    Ok((h.to_string(), port))
}

/// Connect TCP ke `target` ("host:port") memakai cache DNS; semua IP dicoba
/// paralel (happy-eyeballs). Stream dikembalikan dengan TCP_NODELAY aktif.
pub async fn connect_tcp(target: &str) -> Result<TcpStream, String> {
    let (host, addrs) = resolve_cached(target).await?;
    connect_addrs(&host, &addrs).await
}

/// Connect ke daftar SocketAddr yang sudah diresolusi. Semua alamat dicoba
/// bersamaan; yang pertama berhasil dipakai.
pub async fn connect_addrs(host: &str, addrs: &[SocketAddr]) -> Result<TcpStream, String> {
    if addrs.is_empty() {
        return Err(format!("dial {host}: tidak ada alamat"));
    }
    let mut set = tokio::task::JoinSet::new();
    for (i, a) in addrs.iter().cloned().enumerate() {
        set.spawn(async move {
            // Jeda kecil untuk alamat berikutnya: utamakan alamat pertama
            // (biasanya terdekat) tanpa mengorbankan failover cepat.
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(150 * i as u64)).await;
            }
            let r = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await;
            (a, r)
        });
    }
    let mut last = String::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((_a, Ok(Ok(tcp)))) => {
                let _ = tcp.set_nodelay(true);
                set.abort_all();
                return Ok(tcp);
            }
            Ok((a, Ok(Err(e)))) => last = format!("connect {a}: {e}"),
            Ok((a, Err(_))) => last = format!("connect {a}: timeout"),
            Err(e) => last = format!("connect join: {e}"),
        }
    }
    Err(format!("dial {host}: {last}"))
}

/// Resolve semua IPv4 untuk `host` (tanpa port) — dipakai neo-ui untuk
/// bypass route: SEMUA A record server VPN harus keluar lewat jalur lama,
/// bukan hanya IP pertama (kalau tidak, IP kedua masuk TUN dan loop).
pub fn resolve_ipv4_all(host: &str) -> Vec<std::net::Ipv4Addr> {
    use std::net::ToSocketAddrs;
    let h = host.trim();
    if h.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        return vec![ip];
    }
    let mut out: Vec<std::net::Ipv4Addr> = Vec::new();
    if let Ok(it) = (h, 0u16).to_socket_addrs() {
        for a in it {
            if let std::net::IpAddr::V4(v4) = a.ip() {
                if !out.contains(&v4) {
                    out.push(v4);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_variants() {
        assert_eq!(split_host_port("example.com:443").unwrap(), ("example.com".into(), 443));
        assert_eq!(split_host_port("[::1]:8443").unwrap(), ("::1".into(), 8443));
        assert!(split_host_port("example.com").is_err());
    }

    #[test]
    fn ip_literal_resolves_without_dns() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (h, addrs) = rt.block_on(resolve_cached("1.2.3.4:443")).unwrap();
        assert_eq!(h, "1.2.3.4");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 443);
    }

    #[test]
    fn pin_target_keeps_entry() {
        clear_dns_cache();
        let v4 = pin_target("127.0.0.1:443", Duration::from_secs(3600));
        assert_eq!(v4, vec![std::net::Ipv4Addr::new(127, 0, 0, 1)]);
        assert!(cache_get("127.0.0.1:443").is_some());
        clear_dns_cache();
        assert!(cache_get("127.0.0.1:443").is_some(), "pinned tidak boleh ikut dihapus");
    }

    #[test]
    fn expired_pin_still_used_as_stale_fallback() {
        clear_dns_cache();
        // Pin dengan TTL 0 langsung kedaluwarsa (tidak bisa lewat cache_get),
        // tetapi tetap tersedia sebagai fallback terakhir.
        let ip = std::net::Ipv4Addr::new(203, 0, 113, 10);
        pin_addrs("vpn.example.invalid:443", &[ip], Duration::from_secs(0));
        assert!(cache_get("vpn.example.invalid:443").is_none());
        let stale = cache_get_stale("vpn.example.invalid:443").expect("stale pinned entry");
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].ip(), std::net::IpAddr::V4(ip));
        assert_eq!(stale[0].port(), 443);
        clear_dns_cache();
    }

    #[test]
    fn pin_addrs_marks_entry_pinned() {
        clear_dns_cache();
        let ips = [
            std::net::Ipv4Addr::new(203, 0, 113, 20),
            std::net::Ipv4Addr::new(203, 0, 113, 21),
        ];
        pin_addrs("vpn2.example.invalid:443", &ips, Duration::from_secs(3600));
        let addrs = cache_get("vpn2.example.invalid:443").expect("pinned addrs");
        assert_eq!(addrs.len(), 2);
        // Refresh pin (mis. dari watchdog) tidak boleh menghapus status pinned.
        pin_addrs("vpn2.example.invalid:443", &ips[..1], Duration::from_secs(3600));
        clear_dns_cache();
        let after = cache_get("vpn2.example.invalid:443").expect("pinned tetap ada");
        assert_eq!(after.len(), 1);
        clear_dns_cache();
    }
}
