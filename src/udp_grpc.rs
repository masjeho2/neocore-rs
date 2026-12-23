//! Lane UDP di atas transport gRPC (xray "gun").
//!
//! Transport gRPC hanya memindahkan byte-stream (Hunk.data); framing UDP tetap
//! milik protokol di atasnya. Karena itu lane gRPC memakai header protocol
//! dengan CMD UDP dan framing datagram yang sama seperti jalur WS:
//!   - trojan: CMD=0x03, datagram ATYP+ADDR+PORT+LEN2+CRLF+DATA
//!   - vless : CMD=0x02, datagram LEN2+DATA
//!   - vmess : cmd=0x02, datagram = satu chunk AEAD
//! Pada gRPC, stream tidak menutup saat idle, jadi lane hidup selama asosiasi.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::corelog;
use crate::grpc_dial;
use crate::socks5::Proto;
use crate::vmess;
use crate::trojan::TargetAddr;

/// Jalankan lane UDP lewat gRPC untuk satu tujuan.
pub async fn run_lane(
    proto: Proto,
    secret: String,
    sni: String,
    tls_port: u16,
    service_name: String,
    authority: Option<String>,
    allow_insecure: bool,
    proxy: crate::proxy::Proxy,
    relay: Arc<UdpSocket>,
    client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>>,
    dest: TargetAddr,
    port: u16,
    mut rx: mpsc::Receiver<super::udp::Dgram>,
) -> Result<(), String> {
    let (real, bug) = crate::tls_dial::resolve(&sni);
    let conn = crate::conns::ConnHandleRef::new(crate::conns::open(
        &crate::socks5::target_host_string(&dest),
        port,
        crate::conns::Proto::Udp,
    ));
    corelog!("[udp-grpc] lane {}:{} svc={service_name}", dest_key(&dest), port);
    let (mut tx, response) = grpc_dial::connect_grpc(
        &real,
        &bug,
        tls_port,
        &service_name,
        authority.as_deref(),
        allow_insecure,
        bug == "notls",
        &proxy,
    )
    .await?;

    // --- message pertama: header protocol dengan CMD UDP
    let (first, mut up_cipher, resp_keys): (Vec<u8>, Option<vmess::DataCipher>, Option<vmess::RespKeys>) =
        match proto {
            Proto::TrojanGrpc => (crate::tls_dial::trojan_head(&secret, &dest, port, crate::trojan::CMD_UDP), None, None),
            Proto::VlessGrpc => (
                crate::tls_dial::vless_head(&secret, &dest, port, crate::vless::CMD_UDP)?,
                None,
                None,
            ),
            Proto::VmessGrpc => {
                let (sealed, ci, rk) = vmess::new_session_cmd(&secret, &dest, port, vmess::CMD_UDP)?;
                (sealed, Some(ci), Some(rk))
            }
            _ => return Err("bukan proto grpc".into()),
        };
    use bytes::Bytes;
    tx.send_data(Bytes::from(grpc_dial::grpc_frame(&first)), false)
        .map_err(|e| format!("grpc send: {e}"))?;

    let conn_up = conn.clone();
    let conn_down = conn.clone();
    // Sisi baca respons berjalan di task terpisah; datagram dikirim ke relay.
    let relay2 = relay.clone();
    let ca2 = client_addr.clone();
    let dest2 = dest.clone();
    let down = tokio::spawn(async move {
        let mut resp = match response.await {
            Ok(r) => r,
            Err(e) => return Err(format!("grpc resp: {e}")),
        };
        if resp.status() != 200 {
            return Err(format!("grpc status {}", resp.status()));
        }
        let mut body = resp.into_body();
        let mut rxbuf: Vec<u8> = Vec::with_capacity(8192);
        let mut vless_hdr = if proto == Proto::VlessGrpc { Some((0u8, 0usize)) } else { None };
        let mut vm_state = if proto == Proto::VmessGrpc { 0u8 } else { 255 };
        let mut vbuf: Vec<u8> = Vec::with_capacity(8192);
        let mut down_cipher = resp_keys.as_ref().map(|r| r.body_cipher());
        let rk = resp_keys.clone();
        while let Some(chunk) = body.data().await {
            let b = match chunk {
                Ok(b) => b,
                Err(e) => return Err(format!("grpc data: {e}")),
            };
            let _ = body.flow_control().release_capacity(b.len());
            rxbuf.extend_from_slice(&b);
            loop {
                let (payload, consumed) = match grpc_dial::grpc_unframe(&rxbuf) {
                    Ok(Some((p, n))) => (p.to_vec(), n),
                    Ok(None) => break,
                    Err(e) => return Err(e),
                };
                rxbuf.drain(..consumed);

                // --- VMess: header respons AEAD lalu chunk body
                if proto == Proto::VmessGrpc {
                    let Some(rk) = &rk else { continue };
                    if vm_state == 0 {
                        vbuf.extend_from_slice(&payload);
                        if vbuf.len() < 18 { continue; }
                        let len_plain = vmess::gcm_open_pub(&rk.len_key, &rk.len_iv, &[], &vbuf[..18])
                            .map_err(|e| format!("header resp: {e}"))?;
                        let hdr_total = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                        let hdr_wire = hdr_total + 16;
                        if vbuf.len() < 18 + hdr_wire { continue; }
                        vmess::gcm_open_pub(&rk.payload_key, &rk.payload_iv, &[], &vbuf[18..18 + hdr_wire])
                            .map_err(|e| format!("payload resp: {e}"))?;
                        vbuf.drain(..18 + hdr_wire);
                        vm_state = 1;
                        // sisa vbuf sudah berisi awal body chunk
                    } else {
                        // state 1: hunk berikutnya adalah potongan body chunk
                        vbuf.extend_from_slice(&payload);
                    }
                    if let Some(c) = &mut down_cipher {
                        let mut out = Vec::new();
                        loop {
                            match c.open_chunk(&vbuf) {
                                Ok((p, used)) => {
                                    vbuf.drain(..used);
                                    out.push(p);
                                    if vbuf.len() < 2 { break; }
                                }
                                Err(e) if e.starts_with("chunk belum lengkap") => break,
                                Err(e) => return Err(format!("chunk resp: {e}")),
                            }
                        }
                        let dbytes: usize = out.iter().map(|p| p.len()).sum();
                        conn_down.add_down(dbytes as u64);
                        send_all(&relay2, &ca2, &dest2, port, out).await;
                    }
                    continue;
                }

                let mut data = payload;
                // --- VLESS: buang header respons di awal
                if let Some((mut state, mut need)) = vless_hdr {
                    while !data.is_empty() {
                        match state {
                            0 => { data.remove(0); state = 1; }
                            1 => {
                                let n = data.remove(0) as usize;
                                if n == 0 { state = 255; break; }
                                state = 2;
                                need = n;
                            }
                            _ => {
                                let take = need.min(data.len());
                                data.drain(..take);
                                need -= take;
                                if need == 0 { state = 255; break; }
                            }
                        }
                    }
                    vless_hdr = if state == 255 { None } else { Some((state, need)) };
                }
                let mut out: Vec<(TargetAddr, u16, Vec<u8>)> = Vec::new();
                match proto {
                    Proto::TrojanGrpc => {
                        if !crate::udp::drain_trojan_pub(&mut data, &mut out) {
                            return Err("frame trojan rusak".into());
                        }
                    }
                    Proto::VlessGrpc => crate::udp::drain_vless_pub(&mut data, &dest2, port, &mut out),
                    _ => {}
                }
                let dbytes: usize = out.iter().map(|(_, _, d)| d.len()).sum();
                conn_down.add_down(dbytes as u64);
                crate::udp::send_out_pub(&relay2, &ca2, out).await;
            }
        }
        Ok(())
    });

    // --- pump up: antrean payload -> message gRPC, berhenti bila sisi baca mati
    let mut down = down;
    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some((d_dest, d_port, payload)) = maybe else { break };
                conn_up.add_up(payload.len() as u64);
                let out = match (&proto, &mut up_cipher) {
                    (Proto::TrojanGrpc, _) => crate::udp::trojan_frame_pub(&d_dest, d_port, &payload),
                    (Proto::VlessGrpc, _) => crate::udp::vless_frame_pub(&payload),
                    (Proto::VmessGrpc, Some(c)) => c.seal_chunk(&payload),
                    _ => return Err("proto grpc tak dikenal".into()),
                };
                if tx.send_data(Bytes::from(grpc_dial::grpc_frame(&out)), false).is_err() {
                    corelog!("[udp-grpc] kirim gagal");
                    return Ok(());
                }
            }
            res = &mut down => {
                let err = match res {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e),
                    Err(e) => Some(e.to_string()),
                };
                let _ = tx.send_data(Bytes::new(), true);
                return match err {
                    // Sesi gRPC server berakhir (mis. 503 di server CDN): lane tutup
                    // dan datagram berikutnya membuka lane baru.
                    Some(e) => { corelog!("[udp-grpc] sesi tutup: {e}"); Ok(()) }
                    None => Ok(()),
                };
            }
        }
    }
    let _ = tx.send_data(Bytes::new(), true);
    Ok(())
}

async fn send_all(
    relay: &UdpSocket,
    ca: &tokio::sync::Mutex<Option<SocketAddr>>,
    dest: &TargetAddr,
    port: u16,
    payloads: Vec<Vec<u8>>,
) {
    let addr = *ca.lock().await;
    if let Some(addr) = addr {
        for p in payloads {
            let dg = crate::udp::build_socks_udp_pub(dest, port, &p);
            let _ = relay.send_to(&dg, addr).await;
        }
    }
}

fn dest_key(d: &TargetAddr) -> String {
    match d {
        TargetAddr::IPv4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
        TargetAddr::IPv6(o) => format!("[{}]", std::net::Ipv6Addr::from(*o)),
        TargetAddr::Domain(s) => s.clone(),
    }
}
