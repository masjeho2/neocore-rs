//! Socks5 inbound (RFC 1928, no-auth) + pump ke trojan-over-WS (tungstenite).
use crate::corelog;

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use futures_util::{SinkExt, StreamExt};

use crate::trojan::TargetAddr;
use crate::tls_dial::connect_trojan_ws;

/// Protokol outbound yang dipakai tunnel.
#[derive(Clone, Copy, PartialEq)]
pub enum Proto {
    Trojan,
    Vless,
    Vmess,
    TrojanGrpc,
    VlessGrpc,
    VmessGrpc,
}

/// Konfigurasi core untuk JNI (semua string, proto di-parse di sini).
#[derive(Clone)]
pub struct Config {
    pub proto: String,
    pub secret: String,
    pub sni: String,
    pub tls_port: u16,
    pub path: String,        // ws path; utk grpc = serviceName
    pub ws_host: String,     // host header WS (kosong = default)
    pub service_name: String, // grpc serviceName (fallback: path)
    pub allow_insecure: bool,
    /// Proxy opsional "ip:port" (kosong = langsung). Lihat crate::proxy.
    pub proxy: String,
    /// VLESS: pakai XUDP (xray modern, datagram bawa tujuan). Default true.
    pub vless_xudp: bool,
    /// Mode Game: lane UDP lebih tahan diam (lobby/loading tidak putus).
    pub game_mode: bool,
    /// VMess: byte `security` dari profil (`scy`): auto/none/zero/aes/chacha.
    pub vmess_security: u8,
}

impl Config {
    fn proto_parsed(&self) -> Proto {
        self.parse_proto().unwrap_or(Proto::Trojan)
    }
    fn path_resolved(&self) -> String {
        let p = self.parse_proto().unwrap_or(Proto::Trojan);
        if matches!(p, Proto::TrojanGrpc | Proto::VlessGrpc | Proto::VmessGrpc) {
            if self.service_name.is_empty() { self.path.clone() } else { self.service_name.clone() }
        } else {
            self.path.clone()
        }
    }
    fn ws_host_opt(&self) -> Option<String> {
        if self.ws_host.is_empty() { None } else { Some(self.ws_host.clone()) }
    }
    fn insecure(&self) -> bool {
        self.allow_insecure
    }
    pub fn parse_proto(&self) -> io::Result<Proto> {
        Ok(match self.proto.as_str() {
            "trojan" => Proto::Trojan,
            "vless" => Proto::Vless,
            "vmess" => Proto::Vmess,
            "trojan-grpc" => Proto::TrojanGrpc,
            "vless-grpc" => Proto::VlessGrpc,
            "vmess-grpc" => Proto::VmessGrpc,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("proto tak dikenal: {other}"),
                ))
            }
        })
    }
}

/// Runtime + abort handle core yang aktif — dipakai stopCore().
static CORE: std::sync::Mutex<Option<(tokio::runtime::Runtime, tokio::task::AbortHandle)>> =
    std::sync::Mutex::new(None);

/// Jalankan core di background: bind listener, spawn accept-loop, langsung
/// return. Error bind dikembalikan; kegagalan belakangan hanya di log.
pub fn start(rt: tokio::runtime::Runtime, addr: String, cfg: Config) -> Result<(), String> {
    crate::conns::clear();
    let r = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        corelog!("[socks5] listening on {addr} insecure={} proto={}", cfg.allow_insecure, cfg.proto);
        Ok::<_, io::Error>(listener)
    });
    match r {
        Ok(listener) => {
            let h = rt.spawn(async move {
                let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
                loop {
                    match listener.accept().await {
                        Ok((client, _)) => {
                            let _ = client.set_nodelay(true);
                            let c = cfg.clone();
                            tasks.retain(|t| !t.is_finished());
                            // Batas sesi: app lokal jahat bisa membuka ribuan
                            // koneksi; tolak di ambang yang jauh melebihi pemakaian
                            // normal (VpnService + beberapa app).
                            if tasks.len() >= 512 {
                                corelog!("[socks5] batas sesi 512 tercapai — koneksi ditolak");
                                continue;
                            }
                            tasks.push(tokio::spawn(async move {
                                let args = (
                                    c.proto_parsed(),
                                    c.secret.clone(),
                                    c.sni.clone(),
                                    c.tls_port,
                                    c.path_resolved(),
                                    c.ws_host_opt(),
                                    c.insecure(),
                                );
                                if let Err(e) = handle_client(
                                    client, args.0, args.1, args.2, args.3, args.4, args.5,
                                    args.6, crate::proxy::Proxy::new(&c.proxy), c.game_mode,
                                    c.vmess_security,
                                )
                                .await
                                {
                                    corelog!("[socks5] sesi: {e}");
                                }
                            }));
                        }
                        Err(e) => {
                            corelog!("[socks5] accept: {e}");
                            break;
                        }
                    }
                }
            });
            *CORE.lock().unwrap() = Some((rt, h.abort_handle()));
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Matikan core (dari thread mana pun): abort listener + drop runtime.
pub fn shutdown() {
    if let Some((rt, h)) = CORE.lock().unwrap().take() {
        h.abort();
        rt.shutdown_timeout(std::time::Duration::from_millis(300));
    }
}

/// (run_socks5_cfg dihapus — logika pemetaan Config kini di Config::path_resolved dll.)

/// Jalankan socks5 listener.
pub async fn run_socks5(
    listen: &str,
    proto: Proto,
    secret: String,
    sni: String,
    port: u16,
    ws_path: String,
    ws_host: Option<String>,
    allow_insecure: bool,
    proxy: crate::proxy::Proxy,
    game_mode: bool,
    vmess_security: u8,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    corelog!("[socks5] listening on {listen}");
    loop {
        let (client, _) = listener.accept().await?;
        // Nagle pada socket yang dipegang aplikasi (bukan tunnel): request
        // kecil seperti paket game tidak boleh ditahan ~40 ms.
        let _ = client.set_nodelay(true);
        let secret = secret.clone();
        let sni = sni.clone();
        let ws_path = ws_path.clone();
        let ws_host = ws_host.clone();
        let proxy = proxy.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(client, proto, secret, sni, port, ws_path, ws_host, allow_insecure, proxy, game_mode, vmess_security).await {
                corelog!("[socks5] sesi: {e}");
            }
        });
    }
}

async fn handle_client(
    mut c: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    proto: Proto,
    secret: String,
    sni: String,
    tls_port: u16,
    ws_path: String,
    ws_host: Option<String>,
    allow_insecure: bool,
    proxy: crate::proxy::Proxy,
    game_mode: bool,
    vmess_security: u8,
) -> io::Result<()> {
    // --- handshake socks5: 05 NMETHODS METHODS -> 05 00 (no-auth)
    // Timeout: aplikasi lokal lain bisa membuka banyak socket lalu mengirim
    // 1 byte dan diam; tanpa batas ini fd/task menumpuk.
    let handshake = async {
        let mut hdr = [0u8; 2];
        c.read_exact(&mut hdr).await?;
        Ok::<[u8; 2], io::Error>(hdr)
    };
    let hdr = match tokio::time::timeout(std::time::Duration::from_secs(15), handshake).await {
        Ok(r) => r?,
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake timeout")),
    };
    if hdr[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bukan socks5"));
    }
    // gRPC mode: ws_path dipakai sebagai serviceName (sesuai mapping app:
    // field "path" diisi serviceName saat network==grpc).
    let n = hdr[1] as usize;
    let mut methods = vec![0u8; n];
    match tokio::time::timeout(std::time::Duration::from_secs(15), c.read_exact(&mut methods)).await {
        Ok(r) => { r?; },
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "methods timeout")),
    }
    c.write_all(&[0x05, 0x00]).await?;

    // --- request
    let mut req = [0u8; 4];
    match tokio::time::timeout(std::time::Duration::from_secs(15), c.read_exact(&mut req)).await {
        Ok(r) => { r?; },
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "request timeout")),
    }
    // CMD: 0x01 CONNECT, 0x03 UDP ASSOCIATE (hev memakai ini untuk trafik UDP).
    let is_udp = match req[1] {
        0x01 => false,
        0x03 => true,
        _ => {
            c.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::new(io::ErrorKind::Unsupported, "cmd tidak didukung"));
        }
    };
    let target = match req[3] {
        0x01 => {
            let mut o = [0u8; 4];
            c.read_exact(&mut o).await?;
            TargetAddr::IPv4(o)
        }
        0x03 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            c.read_exact(&mut d).await?;
            TargetAddr::Domain(String::from_utf8_lossy(&d).into_owned())
        }
        0x04 => {
            let mut o = [0u8; 16];
            c.read_exact(&mut o).await?;
            TargetAddr::IPv6(o)
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "atyp aneh")),
    };
    let mut pb = [0u8; 2];
    c.read_exact(&mut pb).await?;
    let target_port = u16::from_be_bytes(pb);

    // --- UDP ASSOCIATE: relay datagram; alamat di request biasanya 0.0.0.0:0
    if is_udp {
        return crate::udp::handle_associate(
            c,
            crate::udp::UdpCfg {
                proto,
                secret,
                sni,
                tls_port,
                ws_path,
                ws_host,
                allow_insecure,
                proxy,
                vless_xudp: true,
                game_mode,
                lane_queue: if game_mode { 256 } else { 64 },
                vmess_security,
            },
        )
        .await;
    }

    // --- jalur gRPC: pump duplex h2 terpisah (framing berbeda total dari WS)
    if matches!(proto, Proto::TrojanGrpc | Proto::VlessGrpc | Proto::VmessGrpc) {
        return handle_grpc_client(
            c,
            proto,
            secret,
            sni,
            tls_port,
            ws_path, // = serviceName
            ws_host,
            target,
            target_port,
            allow_insecure,
            proxy,
            vmess_security,
        )
        .await;
    }

    // --- tunnel trojan/vless/vmess-over-ws
    let (real, bug) = crate::tls_dial::resolve(&sni);
    // Semua jalur memakai satu tipe WsStream (WsTunnel == VmWs == WsStream).
    let (ws, vmess_pair): (
        Result<crate::tls_dial::WsStream, String>,
        Option<(crate::vmess::DataCipher, crate::vmess::RespKeys)>,
    ) = match proto {
        Proto::Trojan => (
            connect_trojan_ws(
                &real, &bug, tls_port, &ws_path, ws_host.as_deref(), &secret, &target,
                target_port, allow_insecure, crate::trojan::CMD_CONNECT, &proxy,
            )
            .await,
            None,
        ),
        Proto::Vless => (
            crate::tls_dial::connect_vless_ws(
                &real, &bug, tls_port, &ws_path, ws_host.as_deref(), &secret, &target,
                target_port, allow_insecure, crate::vless::CMD_TCP, &proxy,
            )
            .await,
            None,
        ),
        Proto::Vmess => {
            match crate::tls_dial::connect_vmess_ws_cmd(
                &real, &bug, tls_port, &ws_path, ws_host.as_deref(), &secret, &target,
                target_port, allow_insecure, crate::vmess::CMD_TCP, &proxy,
            )
            .await
            {
                Ok((w, ci, rk)) => (Ok(w), Some((ci, rk))),
                Err(e) => (Err(e), None),
            }
        }
        _ => unreachable!("grpc ditangani handle_grpc_client"),
    };
    let ws = ws.map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))?;
    let (vmess_cipher, vmess_resp) = vmess_pair
        .map(|(ci, rk)| (Some(ci), Some(rk)))
        .unwrap_or((None, None));

    // --- success reply
    c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

    // Registry koneksi aktif (UI ala YACD).
    let host_str = target_host_string(&target);
    let conn = crate::conns::ConnHandleRef::new(
        crate::conns::open(&host_str, target_port, crate::conns::guess_proto(target_port, false)),
    );

    // --- pump: socks TCP <-> ws tungstenite
    let (mut cr, mut cw) = tokio::io::split(c);
    let (mut sink, mut stream) = ws.split();

    let mut vmess_cipher_up = vmess_cipher.clone();
    let conn_up = conn.clone();
    let conn_down = conn.clone();
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut counter: u64 = 0;
        loop {
            match cr.read(&mut buf).await {
                Ok(0) => {
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
                Ok(n) => {
                    conn_up.add_up(n as u64);
                    let payload = if let Some(ci) = &mut vmess_cipher_up {
                        let frame = ci.seal_chunk(&buf[..n]);
                        counter += 1;
                        frame
                    } else {
                        buf[..n].to_vec()
                    };
                    if sink.send(Message::Binary(payload)).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let down = tokio::spawn(async move {
        // resp_keys = kunci dekripsi respons VMess (aeAD header + body)
        // VLESS: IV dibangun dari respV.
        // Xray: respIV = MD5(reqIV)?? — di sini kita pakai DataCipher yang sama
        // dengan counter terpisah; verifikasi lewat uji. (respV 4 byte dibuang)
        // VLESS: respons server dimulai VER(1)+ADDON_LEN(1)+[addon] — buang
        // sebelum meneruskan data asli. Trojan: tidak ada header respons.
        // VMess: respons dimulai AES-CFB 4 byte (respV) lalu GCM chunks — tangani di bawah.
        let mut vmess_state: u8 = if proto == Proto::Vmess { 0 } else { 255 };
        // vmess_state 0 = tunggu response header AEAD; body chunk didekripsi dengan cipher response
        let mut vmess_down_cipher = vmess_resp.as_ref().map(|rk| rk.body_cipher());
        let mut down_pending: Vec<u8> = Vec::new();
        let resp_keys = match vmess_resp.clone() {
            Some(r) => r,
            None => crate::vmess::RespKeys { len_key: [0;16], len_iv: [0;12], payload_key: [0;16], payload_iv: [0;12], body_key: [0;16], body_iv12: [0;12], body_iv16: [0;16], security: 0x03, chunked: true, masking: true, padding: true },
        };
        let mut vless_state: u8 = if proto == Proto::Vless { 0 } else { 255 };
        // 0 = belum baca apa pun; 1 = VER sudah, tunggu ADDON_LEN; 2 = buang addon;
        // 255 = pass-through penuh
        let mut need: usize = 0;
        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                Message::Binary(mut b) => {
                    // --- VMess AEAD response:
                    // frame pertama: encLen(2)+tag(16) -> total len; lalu payload AEAD header
                    // (seluruh sisa frame = payload+tag); setelah itu body chunks GCM.
                    if vmess_state == 0 {
                        if b.len() < 18 {
                            corelog!("[vmess-down] resp terlalu pendek: {}", b.len());
                            break;
                        }
                        // 1. decrypt len (2+16)
                        let len_plain = match crate::vmess::gcm_open_pub(
                            &resp_keys.len_key, &resp_keys.len_iv, &[], &b[..18]) {
                            Ok(p) => p,
                            Err(e) => { corelog!("[vmess-down] resp len: {e}"); break; }
                        };
                        let hdr_total = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                        let hdr_wire = hdr_total + 16; // payload + tag
                        if b.len() < 18 + hdr_wire {
                            corelog!("[vmess-down] payload header belum lengkap: {} < {}", b.len(), 18 + hdr_wire);
                            break;
                        }
                        // 2. decrypt payload header (buang — berisi V/opt/addr)
                        if let Err(e) = crate::vmess::gcm_open_pub(
                            &resp_keys.payload_key, &resp_keys.payload_iv, &[], &b[18..18 + hdr_wire]) {
                            corelog!("[vmess-down] resp payload: {e}");
                            break;
                        }
                        // 3. sisanya = chunk body pertama (jika ada)
                        b.drain(..18 + hdr_wire);
                        vmess_state = 255;
                        if b.is_empty() {
                            continue;
                        }
                    }
                    if proto == Proto::Vmess {
                        if let Some(down_cipher) = &mut vmess_down_cipher {
                            // Frame WS bisa memotong chunk di tengah; akumulasi byte
                            // belum terpakai lalu coba lagi di frame berikutnya.
                            down_pending.extend_from_slice(&b);
                            // Batas: satu chunk maks 64 KB + 2 size + padding 64,
                            // jadi buffer normal tak pernah melebihi ~65 KB. Tanpa
                            // batas, server jahat yang mengirim chunk rusak terus-
                            // menerus membuat heap tumbuh tanpa henti (OOM).
                            if down_pending.len() > 256 * 1024 {
                                corelog!("[vmess-down] buffer {B} byte tanpa chunk utuh — sesi ditutup", B = down_pending.len());
                                return;
                            }
                            loop {
                                match down_cipher.open_chunk(&down_pending) {
                                    Ok((p, consumed)) => {
                                        down_pending.drain(..consumed);
                                        conn_down.add_down(p.len() as u64);
                                        if cw.write_all(&p).await.is_err() {
                                            return;
                                        }
                                    }
                                    Err(e) => {
                                        if !down_pending.is_empty() {
                                            corelog!("[vmess-down] {e} pending={}", down_pending.len());
                                        }
                                        break;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                    while !b.is_empty() && vless_state != 255 {
                        match vless_state {
                            0 => {
                                // VER byte (harus 0x00, tapi terima apa adanya)
                                b.remove(0);
                                vless_state = 1;
                            }
                            1 => {
                                need = b.remove(0) as usize;
                                vless_state = if need == 0 { 255 } else { 2 };
                            }
                            2 => {
                                let take = need.min(b.len());
                                b.drain(..take);
                                need -= take;
                                if need == 0 {
                                    vless_state = 255;
                                }
                            }
                            _ => break,
                        }
                    }
                    if !b.is_empty() {
                        conn_down.add_down(b.len() as u64);
                        if cw.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                }
                Message::Close(cf) => {
                    if proto == Proto::Vmess {
                        corelog!("[vmess-down] server close frame: {:?}", cf);
                    }
                    break;
                }
                _ => {} // ping/pong ditangani tungstenite
            }
        }
        let _ = cw.shutdown().await;
    });
    let _ = up.await;
    down.abort();
    Ok(())
}


/// Snapshot koneksi aktif untuk UI (ala YACD Connections).
pub fn connections_json() -> serde_json::Value {
    crate::conns::snapshot_for_rates();
    crate::conns::list_json()
}

/// Reset registry koneksi (dipanggil saat shutdown core).
pub fn clear_connections() {
    crate::conns::clear();
}

/// Host tujuan sebagai string (untuk registry koneksi).
pub(crate) fn target_host_string(t: &TargetAddr) -> String {
    match t {
        TargetAddr::IPv4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
        TargetAddr::IPv6(o) => std::net::Ipv6Addr::from(*o).to_string(),
        TargetAddr::Domain(d) => d.clone(),
    }
}

/// Tunnel gRPC (gun mode): header protocol (trojan/vless) atau vmess session
/// dikirim sebagai message gRPC pertama, lalu data socks mengalir sebagai
/// message tambahan. Respons server = stream message gRPC balasan.
/// Thread-local sesi vmess-grpc (dari match header -> dipakai pump up/down).
thread_local! {
    static VM_SESSION: std::cell::RefCell<Option<(crate::vmess::DataCipher, crate::vmess::RespKeys)>> =
        const { std::cell::RefCell::new(None) };
}

#[allow(clippy::too_many_arguments)]
async fn handle_grpc_client(
    mut c: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    proto: Proto,
    secret: String,
    sni: String,
    tls_port: u16,
    service_name: String,
    ws_host: Option<String>,
    target: TargetAddr,
    target_port: u16,
    allow_insecure: bool,
    proxy: crate::proxy::Proxy,
    vmess_security: u8,
) -> io::Result<()> {
    let (real, bug) = crate::tls_dial::resolve(&sni);
    corelog!("[grpc] dial {}:{} svc={}", real, tls_port, service_name);
    let (mut tx, response) = crate::grpc_dial::connect_grpc(
        &real,
        &bug,
        tls_port,
        &service_name,
        ws_host.as_deref(),
        allow_insecure,
        bug == "notls",
        &proxy,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))?;

    // --- message pertama: header protocol / session vmess
    let first: Vec<u8> = match proto {
        Proto::TrojanGrpc => {
            use sha2::{Digest, Sha224};
            let mut head = Vec::with_capacity(64);
            let digest = Sha224::digest(secret.as_bytes());
            for b in digest {
                crate::tls_dial::push_hex_pub(&mut head, b);
            }
            head.extend_from_slice(b"\r\n");
            head.push(crate::trojan::CMD_CONNECT);
            target.push_addr(&mut head);
            head.extend_from_slice(&target_port.to_be_bytes());
            head.extend_from_slice(b"\r\n");
            head
        }
        Proto::VlessGrpc => {
            let uuid_bytes = crate::vmess::parse_uuid(&secret)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "uuid invalid"))?;
            let mut head = Vec::with_capacity(48);
            head.push(0x00);
            head.extend_from_slice(&uuid_bytes);
            head.push(0x00); // addons len
            head.push(crate::vless::CMD_TCP);
            head.extend_from_slice(&target_port.to_be_bytes());
            match &target {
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
            head
        }
        Proto::VmessGrpc => {
            // session vmess: header sealed + cipher body utk pump-up/down.
            let (sealed, cipher, rk) = crate::vmess::new_session_sec(
                &secret,
                &target,
                target_port,
                crate::vmess::CMD_TCP,
                vmess_security,
            )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            VM_SESSION.with(|s| {
                *s.borrow_mut() = Some((cipher, rk));
            });
            sealed
        }
        _ => unreachable!(),
    };
    use bytes::Bytes;
    corelog!("[grpc] kirim message pertama ({} byte)", first.len());
    tx.send_data(Bytes::from(crate::grpc_dial::grpc_frame(&first)), false)
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, format!("grpc send: {e}")))?;

    // Ambil sesi vmess (thread-local diset di match atas).
    let (vmess_up_cipher, vmess_resp_keys) = if proto == Proto::VmessGrpc {
        VM_SESSION.with(|s| s.borrow_mut().take()).map(|(c, rk)| (Some(c), Some(rk)))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };

    // PENTING: jangan tunggu response headers sebelum socks reply — grpc-go menahan
    // HEADERS sampai handler server berjalan (recv pertama), dan server menunggu data
    // dari kita. Kirim socks reply segera supaya socks client mulai mengirim.
    corelog!("[grpc] kirim socks reply (tanpa tunggu headers)");
    c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    let conn = crate::conns::ConnHandleRef::new(crate::conns::open(
        &target_host_string(&target),
        target_port,
        crate::conns::guess_proto(target_port, false),
    ));
    let conn_up = conn.clone();
    let conn_down = conn.clone();
    let (mut cr2, mut cw2) = tokio::io::split(c);

    // --- pump up: socks -> grpc messages
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut vmess_up = vmess_up_cipher;
        loop {
            match cr2.read(&mut buf).await {
                Ok(0) => {
                    corelog!("[grpc-up] eof, end stream");
                    // Jangan kirim HEADERS trailers: bila server sudah menutup stream
                    // (respons selesai), itu protocol error CONNECTION-level (illegal
                    // stream id) yang mematikan seluruh koneksi h2. Cukup tutup arah
                    // kirim dengan DATA END_STREAM kosong; error diabaikan.
                    let _ = tx.send_data(Bytes::new(), true);
                    break;
                }
                Ok(n) => {
                    conn_up.add_up(n as u64);
                    // vmess: seal chunk dulu, lalu bungkus jadi hunk
                    let out = if let Some(ci) = &mut vmess_up {
                        ci.seal_chunk(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    let msg = Bytes::from(crate::grpc_dial::grpc_frame(&out));
                    if tx.send_data(msg, false).is_err() {
                        corelog!("[grpc-up] send err");
                        break;
                    }
                }
                Err(e) => { corelog!("[grpc-up] read err {e}"); break; }
            }
        }
    });

    // --- pump down: grpc messages -> socks. HEADERS response dicek di sini.
    // VLESS: hunk pertama dimulai VER(1)+ADDON_LEN(1)+[addon] — buang sebelum data asli.
    let mut vless_strip: u8 = if proto == Proto::VlessGrpc { 0 } else { 255 };
    let mut vless_need: usize = 0;
    corelog!("[grpc] pump-down mulai, tunggu headers...");
    let resp = match response.await {
        Ok(r) => {
            corelog!("[grpc] headers: status {}", r.status());
            r
        }
        Err(e) => {
            corelog!("[grpc] resp err: {e}");
            let _ = cw2.shutdown().await;
            let _ = up.await;
            return Ok(());
        }
    };
    if resp.status() != 200 {
        corelog!("[grpc] status {}", resp.status());
        let _ = cw2.shutdown().await;
        let _ = up.await;
        return Ok(());
    }
    let mut body = resp.into_body();

    // --- pump down: grpc messages -> socks
    let mut rxbuf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut dbg = std::env::var("GRPC_DEBUG").is_ok();
    // --- VMess state (pump-down)
    let mut vmess_state: u8 = if proto == Proto::VmessGrpc { 0 } else { 255 };
    let mut vbuf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut vmess_down = vmess_resp_keys.as_ref().map(|r| r.body_cipher());
    let rk = vmess_resp_keys.clone().unwrap_or(crate::vmess::RespKeys {
        len_key: [0; 16], len_iv: [0; 12], payload_key: [0; 16], payload_iv: [0; 12],
        body_key: [0; 16], body_iv12: [0; 12], body_iv16: [0; 16],
        security: 0x03, chunked: true, masking: true, padding: true,
    });
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(b) => {
                if dbg {
                    corelog!("[grpc-down] DATA frame {} byte", b.len());
                }
                // Lepas flow-control h2; tanpa ini window habis (~32 KB) dan
                // transfer besar macet.
                let _ = body.flow_control().release_capacity(b.len());
                rxbuf.extend_from_slice(&b);
                // ekstrak semua message lengkap
                loop {
                    // payload = isi Hunk (setelah proto header); consumed = panjang frame gRPC
                    let (payload, consumed) = match crate::grpc_dial::grpc_unframe(&rxbuf) {
                        Ok(Some((p, n))) => (p.to_vec(), n),
                        Ok(None) => break,
                        Err(e) => {
                            corelog!("[grpc-down] {e}");
                            return Ok(());
                        }
                    };
                    rxbuf.drain(..consumed);
                    // --- VMess: response AEAD header + body chunks pada byte-stream
                    if proto == Proto::VmessGrpc {
                        if dbg { corelog!("[vmess-grpc] hunk {} byte", payload.len()); }
                        if vmess_state == 0 {
                            vbuf.extend_from_slice(&payload);
                            // butuh 18 byte encLen dulu
                            if vbuf.len() < 18 { continue; }
                            let len_plain = match crate::vmess::gcm_open_pub(
                                &rk.len_key, &rk.len_iv, &[], &vbuf[..18]) {
                                Ok(p) => p,
                                Err(e) => { corelog!("[vmess-grpc-down] len: {e}"); return Ok(()); }
                            };
                            let hdr_total = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                            let hdr_wire = hdr_total + 16;
                            if vbuf.len() < 18 + hdr_wire { continue; }
                            if let Err(e) = crate::vmess::gcm_open_pub(
                                &rk.payload_key, &rk.payload_iv, &[], &vbuf[18..18 + hdr_wire]) {
                                corelog!("[vmess-grpc-down] payload: {e}");
                                return Ok(());
                            }
                            vbuf.drain(..18 + hdr_wire);
                            vmess_state = 1;
                            // lanjut proses sisa vbuf sebagai body chunk (jangan tunggu
                            // hunk baru — respons bisa lengkap dalam 1 hunk)
                            if vbuf.len() < 2 { continue; }
                        }
                        // state 1: body chunks — feed ke vbuf lalu buka chunk
                        vbuf.extend_from_slice(&payload);
                        loop {
                            let down_cipher = match &mut vmess_down {
                                Some(c) => c,
                                None => break,
                            };
                            match down_cipher.open_chunk(&vbuf) {
                                Ok((p, consumed)) => {
                                    vbuf.drain(..consumed);
                                    if !p.is_empty() {
                                        conn_down.add_down(p.len() as u64);
                                        if cw2.write_all(&p).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    if vbuf.len() < 2 { break; }
                                }
                                Err(e) if e.starts_with("chunk belum lengkap") => break,
                                Err(e) => {
                                    corelog!("[vmess-grpc-down] {e}");
                                    return Ok(());
                                }
                            }
                        }
                        continue;
                    }
                    // strip header respons VLESS (VER + ADDON_LEN + addon)
                    if vless_strip != 255 {
                        let mut p = payload;
                        while !p.is_empty() {
                            match vless_strip {
                                0 => { p.remove(0); vless_strip = 1; }
                                1 => {
                                    vless_need = p.remove(0) as usize;
                                    vless_strip = if vless_need == 0 { 255 } else { 2 };
                                }
                                2 => {
                                    let take = vless_need.min(p.len());
                                    p.drain(..take);
                                    vless_need -= take;
                                    if vless_need == 0 { vless_strip = 255; }
                                }
                                _ => break,
                            }
                        }
                        if !p.is_empty() {
                            conn_down.add_down(p.len() as u64);
                            if cw2.write_all(&p).await.is_err() {
                                return Ok(());
                            }
                        }
                    } else if !payload.is_empty() {
                        conn_down.add_down(payload.len() as u64);
                        if cw2.write_all(&payload).await.is_err() {
                            return Ok(());
                        }
                    }
                }
            }
            Err(e) => {
                corelog!("[grpc-down] stream err: {e}");
                break;
            }
        }
    }
    // trailers (grpc-status) — cek status akhir
    let _ = body.trailers().await;
    let _ = cw2.shutdown().await;
    let _ = up.await;
    Ok(())
}
