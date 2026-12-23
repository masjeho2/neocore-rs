//! Codec WebSocket minimal: cukup binary frame + masking client->server.
//! Server->client tidak masked. Tanpa fragmentation/controle-frame canggih.

use std::io;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Tulis satu binary frame (masked) ke stream.
pub async fn write_masked_frame<S: AsyncWrite + Unpin>(
    s: &mut S,
    payload: &[u8],
    fin: bool,
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(14);
    hdr.push(if fin { 0x82 } else { 0x02 }); // FIN + binary
    let len = payload.len();
    let mask_bit = 0x80;
    if len < 126 {
        hdr.push(mask_bit | len as u8);
    } else if len <= 0xFFFF {
        hdr.push(mask_bit | 126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(mask_bit | 127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    // mask key 4 byte (nilai bebas; pakai counter statis — masking keamanan transport TLS sudah menangani)
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    hdr.extend_from_slice(&mask);
    s.write_all(&hdr).await?;
    let masked: Vec<u8> = payload
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % 4])
        .collect();
    s.write_all(&masked).await
}

/// Baca header + payload frame server (unmasked). Abaikan ping; close = EOF.
/// Fragmentasi ditangani dengan Box::pin agar tidak rekursi async.
pub fn read_frame<'a, S: AsyncRead + Unpin + Send>(s: &'a mut S) -> Pin<Box<dyn Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'a>> {
    Box::pin(async move {
        loop {
            let mut h = [0u8; 2];
            match s.read_exact(&mut h).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            let opcode = h[0] & 0x0F;
            let masked = h[1] & 0x80 != 0;
            let mut len = (h[1] & 0x7F) as u64;
            if len == 126 {
                let mut b = [0u8; 2];
                s.read_exact(&mut b).await?;
                len = u16::from_be_bytes(b) as u64;
            } else if len == 127 {
                let mut b = [0u8; 8];
                s.read_exact(&mut b).await?;
                len = u64::from_be_bytes(b);
            }
            let mask = if masked {
                let mut m = [0u8; 4];
                s.read_exact(&mut m).await?;
                Some(m)
            } else {
                None
            };
            if opcode == 0x8 {
                return Ok(None); // close
            }
            if opcode == 0x9 {
                // ping: buang payload, tunggu frame berikut
                let mut skip = vec![0u8; len as usize];
                s.read_exact(&mut skip).await?;
                continue;
            }
            let mut payload = vec![0u8; len as usize];
            s.read_exact(&mut payload).await?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            // binary(2)/continuation(0)/text(1): teruskan
            return Ok(Some(payload));
        }
    })
}

/// Bungkus stream TLS menjadi WS-framed duplex untuk pipe socks5.
pub struct WsFramed<S> {
    pub inner: S,
    pub rx_buf: std::collections::VecDeque<u8>,
    /// Frame keluar yang sedang ditulis (parsial) — dipertahankan antar poll
    /// supaya tidak ada byte ditulis ulang saat TLS Pending di tengah frame.
    pub tx_buf: std::collections::VecDeque<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WsFramed<S> {
    fn mask_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(0x82); // FIN + binary
        let len = payload.len();
        let mask_bit = 0x80u8;
        if len < 126 {
            out.push(mask_bit | len as u8);
        } else if len <= 0xFFFF {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for WsFramed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 1. Serve dari buffer sisa dulu.
        if !self.rx_buf.is_empty() {
            let n = std::cmp::min(buf.remaining(), self.rx_buf.len());
            let data: Vec<u8> = self.rx_buf.drain(..n).collect();
            buf.put_slice(&data);
            return Poll::Ready(Ok(()));
        }
        // 2. Kalau caller minta 0 byte, tunggu tanpa baca (hindari frame hilang).
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 3. Baca frame baru. read_frame mengembalikan future ter-boxed; poll hingga Ready.
        let this = &mut *self as *mut Self;
        // SAFETY: self dipinjam tunggal di sini (Pin<&mut Self> eksklusif).
        let me = unsafe { &mut *this };
        let fut = read_frame(&mut me.inner);
        let mut fut = fut;
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(Some(payload))) => {
                let n = std::cmp::min(buf.remaining(), payload.len());
                buf.put_slice(&payload[..n]);
                for b in &payload[n..] {
                    self.rx_buf.push_back(*b);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(())), // EOF logis
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for WsFramed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Kalau masih ada frame lama yang belum selesai ditulis: flush dulu.
        if !self.tx_buf.is_empty() {
            loop {
                // tulis sebanyak yang TLS terima, tanpa membuat ulang data
                let (front, rest) = self.tx_buf.as_slices();
                if front.is_empty() && rest.is_empty() {
                    break;
                }
                let mut combined = Vec::with_capacity(front.len() + rest.len());
                combined.extend_from_slice(front);
                combined.extend_from_slice(rest);
                let n = match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                for _ in 0..n {
                    self.tx_buf.pop_front();
                }
                if self.tx_buf.is_empty() {
                    break;
                }
                // masih tersisa: poll lagi dengan cx yang sama (TLS mungkin sudah bisa)
            }
        }
        // Enkapsulasi payload jadi frame, tulis, dan sisakan bila TLS Pending.
        let framed = Self::mask_frame(buf);
        loop {
            let (front, rest) = self.tx_buf.as_slices();
            if front.is_empty() && rest.is_empty() {
                // belum ada sisa: tulis frame baru
                match Pin::new(&mut self.inner).poll_write(cx, &framed) {
                    Poll::Ready(Ok(n)) => {
                        for b in &framed[n..] {
                            self.tx_buf.push_back(*b);
                        }
                        if self.tx_buf.is_empty() {
                            return Poll::Ready(Ok(buf.len()));
                        }
                        return Poll::Ready(Ok(buf.len()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        // simpan seluruh frame untuk poll berikutnya
                        for b in &framed {
                            self.tx_buf.push_back(*b);
                        }
                        return Poll::Pending;
                    }
                }
            } else {
                // ada sisa sebelumnya: lanjutkan menulisnya dulu (sudah ditangani di atas)
                return Poll::Ready(Ok(buf.len()));
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // pastikan sisa frame keluar sebelum flush TLS
        while !self.tx_buf.is_empty() {
            let (front, rest) = self.tx_buf.as_slices();
            let mut combined = Vec::with_capacity(front.len() + rest.len());
            combined.extend_from_slice(front);
            combined.extend_from_slice(rest);
            match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                Poll::Ready(Ok(n)) => {
                    for _ in 0..n {
                        self.tx_buf.pop_front();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // kirim close frame lalu shutdown TLS
        let close = [0x88u8, 0x80, 0, 0, 0, 0]; // close masked len 0
        if let Poll::Ready(Err(e)) = Pin::new(&mut self.inner).poll_write(cx, &close) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
