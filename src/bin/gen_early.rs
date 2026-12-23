//! Cetak header VMess (base64) untuk uji early data.
//! Pakai: gen_early <uuid> <target_host> <target_port>
use onering_rs::trojan::TargetAddr;
use onering_rs::vmess;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (sealed, _, _) = vmess::new_session(
        &a[1],
        &TargetAddr::Domain(a[2].clone()),
        a[3].parse().unwrap(),
    ).unwrap();
    // base64 standar
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in sealed.chunks(3) {
        let n = (c[0] as u32) << 16
            | (c.get(1).copied().unwrap_or(0) as u32) << 8
            | c.get(2).copied().unwrap_or(0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    println!("{out}");
}
