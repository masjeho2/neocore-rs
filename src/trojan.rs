//! Trojan client protocol (over apa pun yang menyediakan AsyncRead+Write).
//! Format: hex(SHA224(password)) CRLF CMD(1) ATYP(1) ADDR PORT(2) CRLF  [data...]
//! CMD: 0x01 CONNECT (cukup untuk socks5 tunneling)

use sha2::{Digest, Sha224};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CMD_CONNECT: u8 = 0x01;
/// Trojan CMD untuk datagram UDP (satu koneksi per tujuan).
pub const CMD_UDP: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    IPv4([u8; 4]),
    IPv6([u8; 16]),
    Domain(String),
}

impl TargetAddr {
    fn atyp(&self) -> u8 {
        match self {
            TargetAddr::IPv4(_) => 0x01,
            TargetAddr::IPv6(_) => 0x04,
            TargetAddr::Domain(_) => 0x03,
        }
    }

    /// Tulis ATYP+ADDR (tanpa port) ke buffer — format socks5 dan trojan sama.
    pub fn push_addr(&self, v: &mut Vec<u8>) {
        v.push(self.atyp());
        match self {
            TargetAddr::IPv4(o) => v.extend_from_slice(o),
            TargetAddr::IPv6(o) => v.extend_from_slice(o),
            TargetAddr::Domain(d) => {
                v.push(d.len() as u8);
                v.extend_from_slice(d.as_bytes());
            }
        }
    }
}

/// Tulis Trojan request header ke stream.
pub async fn write_request<S: AsyncWrite + Unpin>(
    s: &mut S,
    password: &str,
    target: &TargetAddr,
    port: u16,
) -> io::Result<()> {
    let hash = hex_sha224(password.as_bytes());
    let mut head = Vec::with_capacity(64);
    head.extend_from_slice(hash.as_bytes());
    head.extend_from_slice(b"\r\n");
    head.push(CMD_CONNECT);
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
            head.push(0x03);
            head.push(d.len() as u8);
            head.extend_from_slice(d.as_bytes());
        }
    }
    head.extend_from_slice(&port.to_be_bytes());
    head.extend_from_slice(b"\r\n");
    s.write_all(&head).await
}

fn hex_sha224(data: &[u8]) -> String {
    let out = Sha224::digest(data);
    let mut s = String::with_capacity(56);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Bungkus: tulis header Trojan sekali, lalu pass-through polos.
/// Ini yang membuat pipe socks5 -> trojan jadi sederhana.
pub struct TrojanClient<S> {
    inner: S,
    header_sent: bool,
    password: String,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TrojanClient<S> {
    pub fn new(inner: S, password: String) -> Self {
        Self { inner, header_sent: false, password }
    }

    fn write_header<'a>(
        &'a mut self,
        target: &'a TargetAddr,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>
    where
        S: Send + 'a,
    {
        Box::pin(async move {
            if !self.header_sent {
                write_request(&mut self.inner, &self.password, target, port).await?;
                self.header_sent = true;
            }
            Ok(())
        })
    }
}

use std::future::Future;

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for TrojanClient<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for TrojanClient<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// TargetAddr tidak di-carry di struct (header dikirim dari pipe), jadi
// pipe akan memakai write_request langsung; TrojanClient dibuat hanya
// kalau perlu abstraksi. Helper pipe ada di module socks5.
pub fn new_client<S: AsyncRead + AsyncWrite + Unpin>(inner: S, password: String) -> TrojanClient<S> {
    TrojanClient::new(inner, password)
}
