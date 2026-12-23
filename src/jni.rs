//! JNI bridge untuk NeoVPN Android.
//!
//! Satu socks5 listener internal per app; app Android set VpnService
//! mengarah semua traffic ke socks5 ini (127.0.0.1:<port>).
//! Rust memutuskan proto/transport dari string config yang dikirim Kotlin.

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;

use crate::socks5::{self, Config};

fn strings_to_config(
    env: &mut JNIEnv,
    proto: &JString,
    secret: &JString,
    sni: &JString,
    port: jint,
    path: &JString,
    ws_host: &JString,
    service_name: &JString,
    allow_insecure: bool,
    proxy: &JString,
    game_mode: bool,
    vmess_security: &JString,
) -> Result<Config, String> {
    let mut get = |s: &JString| -> Result<String, String> {
        env.get_string(s)
            .map_err(|e| format!("jni get_string: {e}"))
            .map(|x| x.to_string_lossy().into_owned())
    };
    Ok(Config {
        proto: get(proto)?,
        secret: get(secret)?,
        sni: get(sni)?,
        tls_port: port as u16,
        path: get(path)?,
        ws_host: get(ws_host)?,
        service_name: get(service_name)?,
        allow_insecure,
        proxy: get(proxy)?,
        // Klien VLESS selalu memakai XUDP untuk UDP (lihat udp.rs).
        vless_xudp: true,
        game_mode,
        vmess_security: crate::vmess::security_from_name(&get(vmess_security)?),
    })
}

/// Mulai socks5 listener (NON-blocking: bind + spawn accept-loop, langsung
/// return). Error bind (port dipakai) dilempar ke Kotlin.
#[no_mangle]
pub extern "system" fn Java_com_neovpn_handler_RustCore_startCore<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    listen_port: jint,
    proto: JString<'local>,
    secret: JString<'local>,
    sni: JString<'local>,
    tls_port: jint,
    path: JString<'local>,
    ws_host: JString<'local>,
    service_name: JString<'local>,
    allow_insecure: jboolean,
    proxy: JString<'local>,
    game_mode: jboolean,
    vmess_security: JString<'local>,
) -> jstring {
    let cfg = match strings_to_config(
        &mut env, &proto, &secret, &sni, tls_port, &path, &ws_host, &service_name,
        allow_insecure != 0, &proxy, game_mode != 0, &vmess_security,
    ) {
        Ok(c) => c,
        Err(e) => return throw(&mut env, e),
    };

    // Runtime dikecilkan: HP pengguna bervariasi (1-8 core). Thread worker
    // (1 per core) tidak menambah throughput karena jalur ini single-socket —
    // 2 worker sudah cukup untuk latency; blocking thread di-turunkan supaya
    // peak RAM di HP murah / RAM penuh tidak membengkak.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return throw(&mut env, format!("runtime: {e}")),
    };

    let addr = format!("127.0.0.1:{listen_port}");
    match socks5::start(rt, addr, cfg) {
        Ok(()) => match env.new_string("ok") {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(e) => throw(&mut env, e),
    }
}

/// Stop core (tutup listener; dipanggil saat VPN off).
#[no_mangle]
pub extern "system" fn Java_com_neovpn_handler_RustCore_stopCore(
    _env: JNIEnv,
    _class: JClass,
) {
    socks5::shutdown();
}

fn throw(env: &mut JNIEnv, msg: String) -> jstring {
    let _ = env.throw_new("java/lang/RuntimeException", &msg);
    std::ptr::null_mut()
}
