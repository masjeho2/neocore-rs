//! VLESS client protocol — header plaintext:
//! VER(1)=0 PROTOINFO_LEN(1)=0 CMD(1)=0x01 PORT(2) ATYP(1) ADDR  [opt: M(1)+addrs]
//! Setelah header, stream pass-through polos (VLESS tidak menyandikan data).

use tokio::io::AsyncWriteExt;

use crate::trojan::TargetAddr;

pub const CMD_TCP: u8 = 0x01;
/// VLESS CMD untuk UDP (datagram LEN2+DATA di body).
pub const CMD_UDP: u8 = 0x02;

/// Tulis header VLESS ke writer. UUID dipakai apa adanya (format teks 36 char).
pub async fn write_vless_header<S: tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    uuid: &str,
    target: &TargetAddr,
    port: u16,
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(48);
    head.push(0x00); // version
    head.push(0x00); // P: addon length = 0
    head.push(CMD_TCP);
    head.extend_from_slice(&port.to_be_bytes());
    match target {
        TargetAddr::IPv4(o) => {
            head.push(0x01);
            head.extend_from_slice(o);
        }
        TargetAddr::IPv6(o) => {
            head.push(0x04);
            head.extend_from_slice(o);
        }
        TargetAddr::Domain(d) => {
            head.push(0x02);
            head.push(d.len() as u8);
            head.extend_from_slice(d.as_bytes());
        }
    }
    head.push(0x00); // M: flow dir bitfield, 0 = tidak kirim client addresses
    s.write_all(&head).await
}
