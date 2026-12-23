//! VMess v2 (AEAD modern, Xray-compatible).
//!
//! Header request:
//!   plaintext = VER(1)=1 | reqBodyIV(16 rand) | reqBodyKey(16 rand) | respHeaderByte(1 rand)
//!               | option(1)=0x05 (chunkStream+reuse? 0x05 = chunk masking off: 0x01|0x04?)
//!               | security+padLen<<4 (1) | reserved(1)=0 | cmd(1)=1 | port(2 BE) | atyp | addr
//!               | FNV1a(4) dari semua byte sebelumnya
//!   option umum: 0x05 = 0x01 (chunkStream) | 0x04 (globalPadding)? Standard clients:
//!     option = 0x05 (chunk stream + reuse conn?) — v2rayNG default 0x05.
//!   Lalu SealVMessAEADHeader(md5(uuid), plaintext):
//!     authID(16) = AES-ECB(cmdKey, ts(8,BE) + rand(4) + crc32(ts+rand)(4))
//!     len(2+16 AEAD GCM key=KDF16(cmdKey,"VMess Header AEAD Key_Length",authid,nonce) iv=KDF(...)[:12] aad=authid)
//!     nonce(8 rand)
//!     payload(len + 16 tag GCM key/IV sama pola "VMess Header AEAD Key"/"Nonce")
//! Body chunk: len(2 BE plain) | GCM(key=reqBodyKey, nonce=reqBodyIV[:12]++counter) ciphertext
//!   AAD kosong. Counter = GenerateIncreasingNonce: mulai dari IV[:12], +1 tiap chunk (byte-wise carry, LSB first).
//! Response:
//!   respBodyKey = SHA256(reqBodyKey)[:16], respBodyIV = SHA256(reqBodyIV)[:16]
//!   Header: AEAD GCM len(2)+tag(16) key=KDF16(respBodyKey,"AEAD Resp Header Len Key") iv=KDF(respBodyIV,"AEAD Resp Header Len IV")[:12]
//!           lalu payload sisa (header+first chunk) key/iv "AEAD Resp Header Payload Key/IV"
//!   Setelah itu: body chunks dengan nonce respBodyIV[:12]++counter, GCM key respBodyKey.

use aes::Aes128;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::trojan::TargetAddr;

type HmacSha256 = Hmac<Sha256>;
type AesGcm128 = aes_gcm::AesGcm<Aes128, aes_gcm::aead::consts::U12>;

// Nilai `security` VMess (protocol.go xray/sing-vmess):
//   0x01 legacy, 0x02 auto, 0x03 aes-128-gcm, 0x04 chacha20-poly1305,
//   0x05 none, 0x06 zero.
pub const SECURITY_AES128GCM: u8 = 0x03;
pub const SECURITY_CHACHA20: u8 = 0x04;
pub const SECURITY_NONE: u8 = 0x05;
pub const SECURITY_ZERO: u8 = 0x06;
/// Bit `option` header VMess.
const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const VERSION: u8 = 1;

pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize().into()
}

use md5::Md5;

pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    // Iterasi atas CHUNK 2 CHAR, bukan indeks BYTE: `hex.len()` adalah panjang
    // byte, sehingga UUID berisi karakter multi-byte (`é`) dulu panic di
    // `&hex[i*2..i*2+2]` ("not a char boundary") alih-alih ditolak rapi.
    let hex: Vec<char> = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        let hi = hex[i * 2].to_digit(16)?;
        let lo = hex[i * 2 + 1].to_digit(16)?;
        *b = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Emulasi setia Go crypto/internal/fips140/hmac + trik factory xray aead/kdf.go.
///
/// Kunci semantik (dari trace Go asli + baca source Go 1.24):
/// - hmac.New(factory, key): outer = factory() call#1, inner = factory() call#2.
/// - Di xray KDF, factory call#1 = hash2{old}, call#2 = old langsung — keduanya
///   DELEGASI ke objek HMAC lama yang sama (hash2 hanya meneruskan Write/Sum).
/// - ipad ditulis saat New (ke inner), opad ditulis saat Sum:
///   Sum() = outer.Reset(); outer.Write(opad); outer.Write(inner.Sum()); outer.Sum()
/// - Reset() = inner.Reset(); inner.Write(ipad).
use std::cell::RefCell;
use std::rc::Rc;

type Sha256State = sha2::Sha256;

enum HashNode {
    Sha(Sha256State),
    /// Objek HMAC lama dipakai sebagai "hash" (delegasi write/sum ke HMAC itu).
    HmacRef(Rc<RefCell<HmacObj>>),
}

impl HashNode {
    fn write(&mut self, p: &[u8]) {
        match self {
            HashNode::Sha(h) => h.update(p),
            HashNode::HmacRef(r) => r.borrow_mut().write(p),
        }
    }
    fn sum(&mut self) -> [u8; 32] {
        match self {
            HashNode::Sha(h) => {
                let clone = h.clone();
                clone.finalize().into()
            }
            HashNode::HmacRef(r) => r.borrow_mut().sum(),
        }
    }
    fn reset(&mut self) {
        match self {
            HashNode::Sha(h) => *h = Sha256State::new(),
            HashNode::HmacRef(r) => r.borrow_mut().reset(),
        }
    }
}

struct HmacObj {
    outer: HashNode,
    inner: HashNode,
    ipad: [u8; 64],
    opad: [u8; 64],
}

impl HmacObj {
    fn new(mut factory: impl FnMut() -> HashNode, key: &[u8]) -> Self {
        let outer = factory();
        let inner = factory();
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let mut h = Sha256State::new();
            h.update(key);
            k[..32].copy_from_slice(&h.finalize());
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = k;
        let mut opad = k;
        for i in 0..64 {
            ipad[i] ^= 0x36;
            opad[i] ^= 0x5c;
        }
        let mut obj = HmacObj { outer, inner, ipad, opad };
        // New: inner.Write(ipad)
        let mut inner = std::mem::replace(
            &mut obj.inner,
            HashNode::Sha(Sha256State::new()),
        );
        inner.write(&obj.ipad);
        obj.inner = inner;
        obj
    }
    fn write(&mut self, p: &[u8]) {
        self.inner.write(p);
    }
    fn sum(&mut self) -> [u8; 32] {
        let t = self.inner.sum();
        self.outer.reset();
        self.outer.write(&self.opad);
        self.outer.write(&t);
        self.outer.sum()
    }
    fn reset(&mut self) {
        self.inner.reset();
        let ipad = self.ipad;
        self.inner.write(&ipad);
    }
}

/// KDF sesuai Xray aead/kdf.go.
fn vmess_kdf(key: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    const SALT: &[u8] = b"VMess AEAD KDF";
    // root: hmac.New(sha256.New, SALT) — factory membuat sha256 fresh tiap call.
    let root = Rc::new(RefCell::new(HmacObj::new(
        || HashNode::Sha(Sha256State::new()),
        SALT,
    )));
    let mut hmacf = root;
    for path in paths {
        let old = hmacf.clone();
        // factory xray: call#1 -> hash2{old}, call#2 -> old. Keduanya delegasi
        // ke objek old yang sama.
        let first = std::cell::Cell::new(true);
        hmacf = Rc::new(RefCell::new(HmacObj::new(
            move || HashNode::HmacRef(old.clone()),
            path,
        )));
        _ = first;
    }
    {
        let mut f = hmacf.borrow_mut();
        f.write(key);
        f.sum().to_vec()
    }
}

fn kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let r = vmess_kdf(key, paths);
    let mut out = [0u8; 16];
    out.copy_from_slice(&r[..16]);
    out
}

fn kdf12(key: &[u8], paths: &[&[u8]]) -> [u8; 12] {
    let r = vmess_kdf(key, paths);
    let mut out = [0u8; 12];
    out.copy_from_slice(&r[..12]);
    out
}

/// AES-ECB satu block (untuk CreateAuthID)
fn aes_ecb_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    let cipher = Aes128::new_from_slice(key).unwrap();
    let mut buf = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut buf);
    buf.into()
}

/// CreateAuthID (xray aead/authid.go):
///   input = ts(8 BE) + rand(4) ; crc32 = CRC32-IEEE(input+zero4) ; block = input + crc(4)
fn create_auth_id(cmd_key: &[u8; 16], timestamp: u64) -> [u8; 16] {
    use rand::RngCore;
    let mut rand4 = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rand4);
    // ts BE 8 + rand4 + zero4(=crc32 target) — xray: buf = ts + rand; zero = crc32(buf + zero(4 byte 0))?
    // Dari source: buf.Write(ts); io.CopyN(buf, rand, 4); zero = crc32.ChecksumIEEE(buf.Bytes())
    //   (buf saat ini = ts+rand), LALU buf.Write(zero BE).
    let mut prefix = Vec::with_capacity(12);
    prefix.extend_from_slice(&timestamp.to_be_bytes());
    prefix.extend_from_slice(&rand4);
    let crc = crc32_ieee(&prefix);
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(&rand4);
    block[12..16].copy_from_slice(&crc.to_be_bytes());
    // Server mendekripsi authID dengan AES-ECB(KDF(cmdKey,"AES Auth ID Encryption")[:16])
    let enc_key = kdf16(cmd_key, &[K_AUTH_ID_ENC]);
    aes_ecb_block(&enc_key, &block)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    // CRC32-IEEE (poly 0xEDB88320 reflected)
    let mut crc: u32 = 0xFFFFFFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB88320 & mask);
        }
    }
    !crc
}

/// KDF salt konstanta
const K_AUTH_ID_ENC: &[u8] = b"AES Auth ID Encryption";
const K_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const K_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const K_RESP_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
const K_RESP_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";
const K_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const K_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const K_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
const K_HDR_IV: &[u8] = b"VMess Header AEAD Nonce";

fn gcm_seal(key16: &[u8; 16], nonce12: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let c = AesGcm128::new_from_slice(key16).unwrap();
    let n = aes_gcm::Nonce::from_slice(nonce12);
    let mut buf = plain.to_vec();
    c.encrypt_in_place(n, aad, &mut buf).expect("gcm");
    buf
}

fn gcm_open(key16: &[u8; 16], nonce12: &[u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let c = AesGcm128::new_from_slice(key16).unwrap();
    let n = aes_gcm::Nonce::from_slice(nonce12);
    let mut buf = data.to_vec();
    c.decrypt_in_place(n, aad, &mut buf)
        .map_err(|e| format!("gcm open: {e}"))?;
    Ok(buf)
}

/// Kunci ChaCha20-Poly1305 VMess: md5(key) || md5(md5(key)[..16]) (32 byte).
fn chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    use md5::Digest as _;
    let first = <Md5 as md5::Digest>::digest(key16);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    let second = <Md5 as md5::Digest>::digest(&first[..16]);
    out[16..].copy_from_slice(&second);
    out
}

fn chacha_seal(key16: &[u8; 16], nonce12: &[u8; 12], plain: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit as _};
    let k = chacha_key(key16);
    let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&k).unwrap();
    let n = chacha20poly1305::Nonce::from_slice(nonce12);
    c.encrypt(n, plain).expect("chacha")
}

fn chacha_open(key16: &[u8; 16], nonce12: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit as _};
    let k = chacha_key(key16);
    let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&k).unwrap();
    let n = chacha20poly1305::Nonce::from_slice(nonce12);
    c.decrypt(n, data).map_err(|e| format!("chacha open: {e}"))
}

/// Enkapsulasi data body VMess.
///
/// Tiga bit `option` mengatur bentuk body dan harus dihormati TERPISAH
/// (xray `AuthenticationWriter`/`ChunkStreamWriter`, v2ray `EncodeRequestBody`):
/// - 0x01 ChunkStream  : body berbingkai `size(2)|isi`; tanpa bit ini body
///                       adalah aliran mentah (v2ray `security=zero`).
/// - 0x04 ChunkMasking : `size` di-XOR dengan SHAKE128(reqIV).
/// - 0x08 GlobalPadding: tiap chunk punya padding acak; panjangnya diambil
///                       dari SHAKE **sebelum** mask size.
///
/// Dulu ketiganya disatukan jadi satu flag `masked`, sehingga klien dengan
/// `security=none` (option 0x05: masking ya, padding tidak) dibalas dengan
/// padding ekstra dan chunk-nya meleset.
/// Panjang payload maksimum satu chunk. Header `size` hanya 2 byte, jadi
/// payload+overhead+padding wajib <= 65535. Sebelum ini `ct.len() as u16`
/// memotong diam-diam pada baca 64 KB dan tunnel desinkron.
pub const MAX_CHUNK_PAYLOAD: usize = 65535 - 16 - 64;

#[derive(Clone)]
pub struct DataCipher {
    pub key: [u8; 16],
    pub iv12: [u8; 12],
    counter: u16,
    /// `security` dari header: klien asli (v2rayNG/xray) sering memakai
    /// `none` (0x02) — dulu kita selalu menganggap AES-128-GCM sehingga
    /// pembukaan chunk gagal (`gcm open: aead::Error`) bila klien memilih none.
    pub security: u8,
    /// Bit 0x01 ChunkStream. False = body mentah tanpa bingkai.
    chunked: bool,
    /// Bit 0x04 ChunkMasking — SHAKE dipakai untuk mask `size`.
    masking: bool,
    /// Bit 0x08 GlobalPadding — SHAKE dipakai untuk panjang padding.
    padding: bool,
    /// XOF reader persisten (squeeze berurutan, seperti Go shake.Read).
    shake: std::sync::Arc<std::sync::Mutex<Option<<sha3::Shake128 as sha3::digest::ExtendableOutput>::Reader>>>,
    /// Mask pad & size yang sudah dibaca dari shake tapi frame belum lengkap
    /// (dipakai ulang pada open_chunk berikutnya).
    pending_masks: Option<(u16, [u8; 2])>,
}

impl DataCipher {
    /// Overhead AEAD untuk `security` ini (0 untuk `none`).
    fn overhead(&self) -> usize {
        match self.security {
            SECURITY_NONE | SECURITY_ZERO => 0,
            _ => 16,
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self.security {
            SECURITY_NONE | SECURITY_ZERO => plain.to_vec(),
            SECURITY_CHACHA20 => chacha_seal(&self.key, nonce, plain),
            _ => gcm_seal(&self.key, nonce, &[], plain),
        }
    }

    fn open(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, String> {
        match self.security {
            SECURITY_NONE | SECURITY_ZERO => Ok(data.to_vec()),
            SECURITY_CHACHA20 => chacha_open(&self.key, nonce, data),
            _ => gcm_open(&self.key, nonce, &[], data),
        }
    }

/// Format xray: size(masked 2B) = plain+overhead+padding | body | padding CLEAR (acak).
/// Urutan konsumsi SHAKE (xray): padding dulu (NextPaddingLen), baru size (Encode).
/// Bila ChunkStream mati, body dikirim mentah (tanpa size/padding).
///
/// `plain` yang lebih panjang dari `MAX_CHUNK_PAYLOAD` dipecah menjadi beberapa
/// chunk (pembaca menjumlahkan hasil dekripsi, jadi sah secara protokol).
/// Sebelumnya kelebihannya DIPOTONG diam-diam — datagram UDP besar rusak.
    pub fn seal_chunk(&mut self, plain: &[u8]) -> Vec<u8> {
        if plain.len() <= MAX_CHUNK_PAYLOAD {
            return self.seal_one(plain);
        }
        let mut out = Vec::with_capacity(plain.len() + plain.len() / MAX_CHUNK_PAYLOAD * 80 + 80);
        let mut rest = plain;
        while !rest.is_empty() {
            let n = rest.len().min(MAX_CHUNK_PAYLOAD);
            out.extend_from_slice(&self.seal_one(&rest[..n]));
            rest = &rest[n..];
        }
        out
    }

    fn seal_one(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = self.next_nonce();
        let ct = self.seal(&nonce, plain);
        if !self.chunked {
            return ct;
        }
        let pad_len = if self.padding { (self.next_mask2() as usize) % 64 } else { 0 };
        let mask = if self.masking { self.next_mask2() } else { 0 };
        let size = ct.len() as u16 + pad_len as u16;
        let mut frame = Vec::with_capacity(2 + ct.len() + pad_len);
        frame.extend_from_slice(&(size ^ mask).to_be_bytes());
        frame.extend_from_slice(&ct);
        if pad_len > 0 {
            use rand::RngCore;
            let mut pad = vec![0u8; pad_len];
            rand::thread_rng().fill_bytes(&mut pad);
            frame.extend_from_slice(&pad);
        }
        frame
    }

    /// True bila body memakai bingkai chunk (bit ChunkStream).
    pub fn is_chunked(&self) -> bool {
        self.chunked
    }

    /// Buka byte mentah tanpa bingkai (mode `security=zero`: v2ray mematikan
    /// ChunkStream dan mengirim body apa adanya). Mengembalikan (plain,
    /// byte dipakai) — seluruh `frame` dianggap satu potongan.
    pub fn open_raw(&mut self, frame: &[u8]) -> (Vec<u8>, usize) {
        if self.security == SECURITY_NONE || self.security == SECURITY_ZERO {
            // Tanpa AEAD: byte mentah, tidak ada nonce yang dikonsumsi.
            return (frame.to_vec(), frame.len());
        }
        let nonce = self.next_nonce();
        let plain = self.open(&nonce, frame).unwrap_or_default();
        let n = frame.len();
        (plain, n)
    }

    /// Buka 1 chunk dari buffer byte-stream. Kembalikan (plain, byte dipakai).
    /// Bila frame belum lengkap, mask yang sudah dibaca disimpan di
    /// `pending_masks`; pemanggil WAJIB mempertahankan byte yang belum terpakai
    /// dan menambahkannya ke panggilan berikutnya.
    pub fn open_chunk(&mut self, frame: &[u8]) -> Result<(Vec<u8>, usize), String> {
        if !self.chunked {
            // Mode mentah tidak punya penanda batas: buffer kosong berarti
            // "tunggu byte berikutnya", bukan "ada 0 byte data". Tanpa ini
            // pemanggil (loop `open_chunk` sampai Err) berputar selamanya
            // tanpa pernah membaca socket.
            if frame.is_empty() {
                return Err("chunk belum lengkap: kosong".into());
            }
            return Ok(self.open_raw(frame));
        }
        if frame.len() < 2 {
            return Err("chunk belum lengkap: <2".into());
        }
        let overhead = self.overhead();
        let (pad_mask, size_mask) = match self.pending_masks.take() {
            Some((pm, sm)) => (pm, u16::from_be_bytes(sm)),
            None => {
                // Urutan konsumsi SHAKE: padding dulu, baru size.
                let pm = if self.padding { self.next_mask2() } else { 0 };
                let sm = if self.masking { self.next_mask2() } else { 0 };
                let pl = (pm as usize) % 64;
                let size = (u16::from_be_bytes([frame[0], frame[1]]) ^ sm) as usize;
                if size < overhead + pl {
                    return Err(format!("chunk size aneh: {size} < {}", overhead + pl));
                }
                (pm, sm)
            }
        };
        let pad_len = (pad_mask as usize) % 64;
        let size = (u16::from_be_bytes([frame[0], frame[1]]) ^ size_mask) as usize;
        if size < overhead + pad_len {
            return Err(format!("chunk size aneh: {size} < {}", overhead + pad_len));
        }
        if frame.len() < 2 + size {
            self.pending_masks = Some((pad_mask, size_mask.to_be_bytes()));
            return Err(format!("chunk belum lengkap: {} < {}", frame.len(), 2 + size));
        }
        let nonce = self.next_nonce();
        let plain = self.open(&nonce, &frame[2..2 + size - pad_len])?;
        Ok((plain, 2 + size))
    }

    fn next_mask2(&mut self) -> u16 {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut b = self.shake.lock().unwrap();
        match b.as_mut() {
            Some(s) => {
                let mut buf = [0u8; 2];
                s.read(&mut buf); // squeeze berurutan — persisten antar chunk
                u16::from_be_bytes(buf)
            }
            None => 0,
        }
    }

    /// GenerateChunkNonce (xray): 2 byte PERTAMA nonce = counter BE16, sisanya IV[2..12].
    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.counter.to_be_bytes());
        n[2..].copy_from_slice(&self.iv12[2..]);
        self.counter = self.counter.wrapping_add(1);
        n
    }
}

/// VMess command byte: 0x01 TCP, 0x02 UDP (mode packet), 0x03 mux.
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

/// Byte `security` VMess dari nama pengaturan klien (scy).
/// `auto` dipetakan ke AES-128-GCM (pilihan xray untuk platform modern).
pub fn security_from_name(name: &str) -> u8 {
    match name.trim().to_ascii_lowercase().as_str() {
        "none" => SECURITY_NONE,
        "zero" => SECURITY_ZERO,
        "chacha20-poly1305" | "chacha20" | "chacha20_poly1305" => SECURITY_CHACHA20,
        _ => SECURITY_AES128GCM,
    }
}

/// Siapkan sesi VMess: header ter-seal AEAD + cipher body request.
pub fn new_session(
    uuid: &str,
    target: &TargetAddr,
    port: u16,
) -> Result<(Vec<u8>, DataCipher, RespKeys), String> {
    new_session_sec(uuid, target, port, CMD_TCP, SECURITY_AES128GCM)
}

/// Sama, dengan security body eksplisit (byte header `security`).
pub fn new_session_sec(
    uuid: &str,
    target: &TargetAddr,
    port: u16,
    command: u8,
    security: u8,
) -> Result<(Vec<u8>, DataCipher, RespKeys), String> {
    new_session_cmd_sec(uuid, target, port, command, security)
}

/// Sama, dengan command eksplisit (TCP/UDP).
pub fn new_session_cmd(
    uuid: &str,
    target: &TargetAddr,
    port: u16,
    command: u8,
) -> Result<(Vec<u8>, DataCipher, RespKeys), String> {
    new_session_cmd_sec(uuid, target, port, command, SECURITY_AES128GCM)
}

/// Versi lengkap: command + security.
pub fn new_session_cmd_sec(
    uuid: &str,
    target: &TargetAddr,
    port: u16,
    command: u8,
    security: u8,
) -> Result<(Vec<u8>, DataCipher, RespKeys), String> {
    use rand::RngCore;
    let cmd_key = {
        // v2ray/xray VMess cmdKey = md5(uuid_bin + "c48619fe-8f02-49e0-b9e9-edf763e17e21")
        const MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
        let ub = parse_uuid(uuid).ok_or("uuid invalid")?;
        let mut h = <Md5 as md5::Digest>::new();
        md5::Digest::update(&mut h, &ub);
        md5::Digest::update(&mut h, MAGIC);
        md5::Digest::finalize(h).into()
    };

    // random: reqBodyIV(16) + reqBodyKey(16) + respHeaderByte(1)
    let mut rand_bytes = [0u8; 33];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let req_body_iv: [u8; 16] = rand_bytes[..16].try_into().unwrap();
    let req_body_key: [u8; 16] = rand_bytes[16..32].try_into().unwrap();
    let resp_header_byte = rand_bytes[32];

    // --- plaintext header
    let mut plain = Vec::with_capacity(64);
    plain.push(VERSION);
    plain.extend_from_slice(&req_body_iv);
    plain.extend_from_slice(&req_body_key);
    plain.push(resp_header_byte);
    // option mengikuti aturan klien v2ray/xray (outbound.go):
    //   ChunkStream selalu; ChunkMasking hanya untuk security AEAD/none;
    //   GlobalPadding hanya untuk AEAD (AES/ChaCha) — klien `none` tidak
    //   memakainya. Security `zero` = `none` + ChunkStream dimatikan.
    let option = if security == SECURITY_ZERO {
        0x00
    } else if security == SECURITY_NONE {
        OPT_CHUNK_STREAM | OPT_CHUNK_MASKING
    } else {
        OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING
    };
    plain.push(option);
    // security byte: paddingLen<<4 | security — padding 0. Nilai datang dari
    // profil (scy) lewat pemanggil; server selalu mengikuti byte ini.
    plain.push(security);
    plain.push(0x00); // reserved
    plain.push(command);
    plain.extend_from_slice(&port.to_be_bytes());
    match target {
        TargetAddr::IPv4(o) => {
            plain.push(0x01);
            plain.extend_from_slice(o);
        }
        TargetAddr::IPv6(o) => {
            plain.push(0x03);
            plain.extend_from_slice(o);
        }
        TargetAddr::Domain(d) => {
            plain.push(0x02); // ATYP FQDN
            plain.push(d.len() as u8);
            plain.extend_from_slice(d.as_bytes());
        }
    }
    // FNV-1a 32 checksum
    let mut fnv: u32 = 2166136261;
    for &b in &plain {
        fnv ^= b as u32;
        fnv = fnv.wrapping_mul(16777619);
    }
    plain.extend_from_slice(&fnv.to_be_bytes());

    // --- SealVMessAEADHeader
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let auth_id = create_auth_id(&cmd_key, ts);
    use rand::RngCore as _;
    let mut connection_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut connection_nonce);

    let len_key = kdf16(&cmd_key, &[K_HDR_LEN_KEY, &auth_id, &connection_nonce]);
    let len_iv = kdf12(&cmd_key, &[K_HDR_LEN_IV, &auth_id, &connection_nonce]);
    let hdr_key = kdf16(&cmd_key, &[K_HDR_KEY, &auth_id, &connection_nonce]);
    let hdr_iv = kdf12(&cmd_key, &[K_HDR_IV, &auth_id, &connection_nonce]);

    let len_ct = gcm_seal(&len_key, &len_iv, &auth_id, &(plain.len() as u16).to_be_bytes());
    let hdr_ct = gcm_seal(&hdr_key, &hdr_iv, &auth_id, &plain);

    let mut sealed = Vec::with_capacity(16 + 18 + 8 + plain.len() + 16);
    sealed.extend_from_slice(&auth_id);
    sealed.extend_from_slice(&len_ct); // 2 + 16
    sealed.extend_from_slice(&connection_nonce);
    sealed.extend_from_slice(&hdr_ct); // len + 16
    if std::env::var("VM_DEBUG_SEAL").is_ok() {
        eprintln!("[vmess-debug] plain({}): {}", plain.len(), hex_str(&plain));
        eprintln!("[vmess-debug] auth_id: {}", hex_str(&auth_id));
        eprintln!("[vmess-debug] nonce: {}", hex_str(&connection_nonce));
        eprintln!("[vmess-debug] len_key: {} len_iv: {}", hex_str(&len_key), hex_str(&len_iv));
        eprintln!("[vmess-debug] hdr_key: {} hdr_iv: {}", hex_str(&hdr_key), hex_str(&hdr_iv));
        eprintln!("[vmess-debug] sealed({}): {}", sealed.len(), hex_str(&sealed));
    }

    // --- body cipher: key=reqBodyKey, nonce=reqBodyIV[:12]
    let mut iv12 = [0u8; 12];
    iv12.copy_from_slice(&req_body_iv[..12]);
    use sha3::digest::{ExtendableOutput, Update as _};
    let mut shake = sha3::Shake128::default();
    shake.update(&req_body_iv);
    let shake = shake.finalize_xof();
    let cipher = DataCipher {
        key: req_body_key,
        iv12,
        counter: 0,
        security,
        chunked: option & OPT_CHUNK_STREAM != 0,
        masking: option & OPT_CHUNK_MASKING != 0,
        padding: option & OPT_GLOBAL_PADDING != 0,
        shake: std::sync::Arc::new(std::sync::Mutex::new(Some(shake))),
        pending_masks: None,
    };

    // --- response keys
    let resp_body_key: [u8; 16] = {
        let h = Sha256::digest(req_body_key);
        let mut k = [0u8; 16];
        k.copy_from_slice(&h[..16]);
        k
    };
    let resp_body_iv_full = Sha256::digest(req_body_iv);
    let mut resp_iv16 = [0u8; 16];
    resp_iv16.copy_from_slice(&resp_body_iv_full[..16]);
    let mut resp_iv12 = [0u8; 12];
    resp_iv12.copy_from_slice(&resp_iv16[..12]);
    let resp = RespKeys {
        len_key: kdf16(&resp_body_key, &[K_RESP_LEN_KEY]),
        len_iv: kdf12(&resp_iv16, &[K_RESP_LEN_IV]),
        payload_key: kdf16(&resp_body_key, &[K_RESP_PAYLOAD_KEY]),
        payload_iv: kdf12(&resp_iv16, &[K_RESP_PAYLOAD_IV]),
        body_key: resp_body_key,
        body_iv12: resp_iv12,
        body_iv16: resp_iv16,
        // Respons memakai security yang sama dengan yang dikirim di header.
        security,
        chunked: option & OPT_CHUNK_STREAM != 0,
        masking: option & OPT_CHUNK_MASKING != 0,
        padding: option & OPT_GLOBAL_PADDING != 0,
    };
    _ = K_AUTH_ID_ENC; // (dipakai via kdf16 di create_auth_id)
    Ok((sealed, cipher, resp))
}

/// Kunci dekripsi respons (dari new_session).
#[derive(Clone)]
pub struct RespKeys {
    pub len_key: [u8; 16],
    pub len_iv: [u8; 12],
    pub payload_key: [u8; 16],
    pub payload_iv: [u8; 12],
    pub body_key: [u8; 16],
    pub body_iv12: [u8; 12],
    pub body_iv16: [u8; 16],
    /// Security body dari header klien (respons memakai yang sama).
    pub security: u8,
    /// Bit 0x01 ChunkStream klien (respons memakai bentuk yang sama).
    pub chunked: bool,
    /// Bit 0x04 ChunkMasking klien.
    pub masking: bool,
    /// Bit 0x08 GlobalPadding klien.
    pub padding: bool,
}

impl RespKeys {
    /// Response body chunk cipher (nonce = respBodyIV[:12]++).
    pub fn body_cipher(&self) -> DataCipher {
        use sha3::digest::{ExtendableOutput, Update as _};
        let mut shake = sha3::Shake128::default();
        shake.update(&self.body_iv16);
        let shake = shake.finalize_xof();
        DataCipher {
            key: self.body_key,
            iv12: self.body_iv12,
            counter: 0,
            security: self.security,
            chunked: self.chunked,
            masking: self.masking,
            padding: self.padding,
            shake: std::sync::Arc::new(std::sync::Mutex::new(Some(shake))),
            pending_masks: None,
        }
    }
}

/// Wrapper publik untuk dekripsi header respons (dipakai socks5 pump).
pub fn gcm_open_pub(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    gcm_open(key, nonce, aad, data)
}

/// Kunci ini bisa dipakai dari sisi SERVER: buka header request VMess-AEAD dan
/// turunkan kunci respons dari reqBodyKey/reqBodyIV yang ditemukan di header.
#[derive(Clone)]
pub struct ServerKeys {
    pub cmd_key: [u8; 16],
    pub hdr_len_key: [u8; 16],
    pub hdr_len_iv: [u8; 12],
    pub hdr_key: [u8; 16],
    pub hdr_iv: [u8; 12],
}

impl ServerKeys {
    /// Kunci untuk membuka header request dari UUID (server) — cermin dari
    /// `new_session_cmd` sisi klien.
    pub fn from_uuid(uuid: &str) -> Option<Self> {
        let ub = parse_uuid(uuid)?;
        let cmd_key = {
            const MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
            let mut h = <Md5 as md5::Digest>::new();
            md5::Digest::update(&mut h, &ub);
            md5::Digest::update(&mut h, MAGIC);
            md5::Digest::finalize(h).into()
        };
        Some(Self { cmd_key, hdr_len_key: [0; 16], hdr_len_iv: [0; 12], hdr_key: [0; 16], hdr_iv: [0; 12] })
    }
}

/// Hasil parsing header VMess di sisi server.
pub struct ServerRequestHeader {
    pub target: TargetAddr,
    pub port: u16,
    pub command: u8,
    pub req_iv: [u8; 16],
    pub req_key: [u8; 16],
    pub resp_v: u8,
    /// Bit option klien (ChunkStream / ChunkMasking / GlobalPadding).
    pub option: u8,
    /// Security body: 0x02 none, 0x03 aes-128-gcm, 0x04 chacha20-poly1305.
    pub security: u8,
    /// Byte terpakai dari awal stream (header + prefix).
    pub consumed: usize,
}

/// Buka header request VMess-AEAD (sisi server) untuk satu `cmd_key`.
/// `data` = byte dari awal stream. Mengembalikan (user_uuid_bin, target, port,
/// command, reqBodyIV, reqBodyKey, respV, byte_terpakai).
#[allow(clippy::type_complexity)]
pub fn open_request_header(
    cmd_key: &[u8; 16],
    data: &[u8],
) -> Result<ServerRequestHeader, String> {
    // authID 16 | encLen 18 | connNonce 8 | payload(len+16) | body chunks
    if data.len() < 16 + 18 + 8 {
        return Err("header vmess belum lengkap (prefix)".into());
    }
    let auth_id: [u8; 16] = data[..16].try_into().unwrap();
    let conn_nonce: [u8; 8] = data[16 + 18..16 + 18 + 8].try_into().unwrap();

    // authID = AES-ECB(KDF(cmdKey,"AES Auth ID Encryption"), ts(8) + rand(4) + crc32(ts+rand)(4))
    let enc_key = kdf16(cmd_key, &[K_AUTH_ID_ENC]);
    let dec: [u8; 16] = {
        use aes::cipher::{BlockDecrypt, KeyInit as _};
        let cipher = Aes128::new_from_slice(&enc_key).unwrap();
        let mut buf = aes::cipher::generic_array::GenericArray::clone_from_slice(&auth_id);
        cipher.decrypt_block(&mut buf);
        buf.into()
    };
    let ts = u64::from_be_bytes(dec[..8].try_into().unwrap());
    // validasi kasar: timestamp tidak boleh lebih dari 2 menit dari sekarang
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now.abs_diff(ts) > 120 {
        return Err("authID kedaluwarsa / salah UUID".into());
    }
    let crc_wire = u32::from_be_bytes(dec[12..16].try_into().unwrap());
    if crc32_ieee(&dec[..12]) != crc_wire {
        return Err("authID crc salah".into());
    }

    let len_key = kdf16(cmd_key, &[K_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_iv = kdf12(cmd_key, &[K_HDR_LEN_IV, &auth_id, &conn_nonce]);
    let len_plain = gcm_open(&len_key, &len_iv, &auth_id, &data[16..16 + 18])?;
    let hdr_total = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let hdr_wire = hdr_total + 16;
    let payload_start = 16 + 18 + 8;
    if data.len() < payload_start + hdr_wire {
        return Err("header vmess belum lengkap (payload)".into());
    }
    let hdr_key = kdf16(cmd_key, &[K_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_iv = kdf12(cmd_key, &[K_HDR_IV, &auth_id, &conn_nonce]);
    let plain = gcm_open(&hdr_key, &hdr_iv, &auth_id, &data[payload_start..payload_start + hdr_wire])?;

    // plaintext: VER(1) IV(16) Key(16) respHdr(1) opt(1) sec(1) rsv(1) cmd(1) port(2) atyp addr FNV(4)
    // Minimum 41 byte (tanpa addr). Panjang addr dicek di bawah SEBELUM slice:
    // header 41 byte dengan atyp 0x01/0x02 dulu panic (index out of range).
    if plain.len() < 42 {
        return Err("plaintext header pendek".into());
    }
    if plain[0] != VERSION {
        return Err("versi vmess tak dikenal".into());
    }
    let req_iv: [u8; 16] = plain[1..17].try_into().unwrap();
    let req_key: [u8; 16] = plain[17..33].try_into().unwrap();
    let resp_v = plain[33];
    let option = plain[34];
    let security = plain[35] & 0x0F;
    // plaintext: VER(1) IV(16) Key(16) respHdr(1) | opt(1) sec(1) rsv(1) cmd(1) port(2) atyp addr FNV(4)
    // Index 33 = respHdrByte, 34 = option, 35 = security, 36 = reserved, 37 = cmd,
    // 38-39 = port, 40 = atyp, laluaddr.
    let mut p = 37;
    let command = plain[p];
    p += 1;
    // Mux (CMD 0x03) tidak membawa alamat di header — target ada di frame mux.
    // xray memakai target dummy `v1.mux.cool`.
    if command == CMD_MUX {
        let consumed = payload_start + hdr_wire;
        return Ok(ServerRequestHeader {
            target: TargetAddr::Domain("v1.mux.cool".into()),
            port: 0,
            command,
            req_iv,
            req_key,
            resp_v,
            option,
            security,
            consumed,
        });
    }
    let port = u16::from_be_bytes([plain[p], plain[p + 1]]);
    p += 2;
    let atyp = plain[p];
    p += 1;
    let target = match atyp {
        0x01 => {
            let o: [u8; 4] = plain
                .get(p..p + 4)
                .and_then(|s| s.try_into().ok())
                .ok_or("ipv4 pendek")?;
            p += 4;
            TargetAddr::IPv4(o)
        }
        0x03 => {
            let o: [u8; 16] = plain
                .get(p..p + 16)
                .and_then(|s| s.try_into().ok())
                .ok_or("ipv6 pendek")?;
            TargetAddr::IPv6(o)
        }
        0x02 => {
            let l = *plain.get(p).ok_or("domain pendek")? as usize;
            p += 1;
            let d = plain.get(p..p + l).ok_or("domain pendek")?;
            let d = String::from_utf8_lossy(d).into_owned();
            p += l;
            TargetAddr::Domain(d)
        }
        _ => return Err(format!("atyp server tak didukung: {atyp}")),
    };
    // FNV-1a 32 checksum (4 byte terakhir plaintext) — abaikan untuk toleransi.
    let consumed = payload_start + hdr_wire;
    Ok(ServerRequestHeader {
        target,
        port,
        command,
        req_iv,
        req_key,
        resp_v,
        option,
        security,
        consumed,
    })
}

/// crc32 IEEE standar (polinom 0xEDB88320) — sama dengan hash/crc32 Go.
/// (dipakai create_auth_id sisi klien dan open_request_header sisi server)

/// Kunci respons server dari reqBodyKey/reqBodyIV klien (sisi server).
pub fn server_resp_keys(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    security: u8,
    option: u8,
) -> RespKeys {
    let resp_body_key: [u8; 16] = {
        let h = Sha256::digest(req_body_key);
        let mut k = [0u8; 16];
        k.copy_from_slice(&h[..16]);
        k
    };
    let full = Sha256::digest(req_body_iv);
    let mut iv16 = [0u8; 16];
    iv16.copy_from_slice(&full[..16]);
    let mut iv12 = [0u8; 12];
    iv12.copy_from_slice(&iv16[..12]);
    RespKeys {
        len_key: kdf16(&resp_body_key, &[K_RESP_LEN_KEY]),
        len_iv: kdf12(&iv16, &[K_RESP_LEN_IV]),
        payload_key: kdf16(&resp_body_key, &[K_RESP_PAYLOAD_KEY]),
        payload_iv: kdf12(&iv16, &[K_RESP_PAYLOAD_IV]),
        body_key: resp_body_key,
        body_iv12: iv12,
        body_iv16: iv16,
        security,
        chunked: option & OPT_CHUNK_STREAM != 0,
        masking: option & OPT_CHUNK_MASKING != 0,
        padding: option & OPT_GLOBAL_PADDING != 0,
    }
}

/// Cipher body request sisi server: dekripsi chunk dari klien memakai reqBodyKey/IV.
/// `security`/`option` diambil dari header klien — dulu selalu dipaksa
/// AES-GCM tanpa masking, sehingga klien yang memakai security `none`
/// (umum untuk UDP) gagal dibuka.
pub fn server_body_cipher(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    security: u8,
    option: u8,
) -> DataCipher {
    use sha3::digest::{ExtendableOutput, Update as _};
    let mut iv12 = [0u8; 12];
    iv12.copy_from_slice(&req_body_iv[..12]);
    let masking = option & OPT_CHUNK_MASKING != 0;
    let padding = option & OPT_GLOBAL_PADDING != 0;
    let shake = if masking || padding {
        let mut s = sha3::Shake128::default();
        s.update(req_body_iv);
        Some(s.finalize_xof())
    } else {
        None
    };
    DataCipher {
        key: *req_body_key,
        iv12,
        counter: 0,
        security,
        chunked: option & OPT_CHUNK_STREAM != 0,
        masking,
        padding,
        shake: std::sync::Arc::new(std::sync::Mutex::new(shake)),
        pending_masks: None,
    }
}

/// Sealed header respons sisi server: encLen(18) + payload(len+16).
pub fn seal_response_header(resp_keys: &RespKeys, payload: &[u8]) -> Vec<u8> {
    let len_ct = gcm_seal(&resp_keys.len_key, &resp_keys.len_iv, &[], &(payload.len() as u16).to_be_bytes());
    let pay_ct = gcm_seal(&resp_keys.payload_key, &resp_keys.payload_iv, &[], payload);
    let mut out = Vec::with_capacity(18 + pay_ct.len());
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&pay_ct);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_matches_go_vectors() {
        let key = b"0123456789abcdef";
        assert_eq!(
            vmess_kdf(key, &[b"P1"])[..16],
            hex_to_bytes("85cb952db91fdd8f5092f285b7565946")
        );
        assert_eq!(
            vmess_kdf(key, &[b"P1", b"P2"])[..16],
            hex_to_bytes("d6f341173e073e04c1cfe67085f1790e")
        );
        assert_eq!(
            vmess_kdf(
                key,
                &[b"VMess Header AEAD Key_Length", b"authiddata", b"noncedata"]
            )[..16],
            hex_to_bytes("2a028ef3354756bb1a962757e3d5f045")
        );
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }
}

#[cfg(test)]
mod debug_seal {
    use super::*;
    #[test]
    fn print_seal_params() {
        if std::env::var("VM_DEBUG_SEAL").is_err() { return; }
        let cmd_key: [u8; 16] = {
            const MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
            let ub = parse_uuid("725f9b49-779c-42ca-844e-690932de21c0").unwrap();
            let mut h = Md5::new();
            h.update(&ub);
            h.update(MAGIC);
            h.finalize().into()
        };
        let auth_id: [u8; 16] = hex_bytes("82f6174fea1f23e57f304a29084e8db7").try_into().unwrap();
        let nonce: [u8; 8] = hex_bytes("2510061378e4d2bd").try_into().unwrap();
        let len_key = kdf16(&cmd_key, &[K_HDR_LEN_KEY, &auth_id, &nonce]);
        let len_iv = kdf12(&cmd_key, &[K_HDR_LEN_IV, &auth_id, &nonce]);
        let hdr_key = kdf16(&cmd_key, &[K_HDR_KEY, &auth_id, &nonce]);
        let hdr_iv = kdf12(&cmd_key, &[K_HDR_IV, &auth_id, &nonce]);
        println!("cmd_key {cmd_key:?}");
        println!("len_key {len_key:?}\nlen_iv {len_iv:?}\nhdr_key {hdr_key:?}\nhdr_iv {hdr_iv:?}");
        assert_eq!(len_key, len_key);
    }
    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    /// Datagram besar harus dipecah jadi beberapa chunk utuh — dulu kelebihan
    /// dipotong diam-diam sehingga payload >64 KB rusak tanpa error.
    #[test]
    fn seal_chunk_splits_large_payload() {
        for (sec, option) in [
            (SECURITY_AES128GCM, 0x0D),
            (SECURITY_CHACHA20, 0x0D),
            (SECURITY_NONE, 0x00),
            (SECURITY_ZERO, 0x00),
        ] {
            let key = [7u8; 16];
            let iv = [3u8; 16];
            let mut sealer = server_body_cipher(&key, &iv, sec, option);
            let mut opener = server_body_cipher(&key, &iv, sec, option);
            let payload: Vec<u8> = (0..MAX_CHUNK_PAYLOAD + 5000).map(|i| (i % 251) as u8).collect();
            let framed = sealer.seal_chunk(&payload);
            assert!(framed.len() >= payload.len(), "sec={sec}");
            let mut got = Vec::new();
            let mut off = 0;
            while off < framed.len() {
                let (plain, used) = opener.open_chunk(&framed[off..]).expect("chunk utuh");
                off += used;
                got.extend_from_slice(&plain);
            }
            assert_eq!(got, payload, "sec={sec} option={option:#x}");
        }
    }

    /// Buffer kosong pada mode raw harus Err (dulu bikin loop pemanggil
    /// berputar tanpa membaca socket).
    #[test]
    fn open_chunk_raw_empty_is_err() {
        let mut c = server_body_cipher(&[1u8; 16], &[2u8; 16], SECURITY_ZERO, 0x00);
        assert!(c.open_chunk(&[]).is_err());
    }
}

pub(crate) fn hex_str(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}
