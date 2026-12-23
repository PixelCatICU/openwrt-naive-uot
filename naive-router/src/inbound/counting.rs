use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Zero-copy stream wrapper around the client side of a TCP relay that updates
/// `tx_bytes` (read from client) and `rx_bytes` (written to client) in real time
/// on every I/O chunk, rather than waiting for `copy_bidirectional_with_sizes` to return.
pub(super) struct CountingStream<'a, S> {
    pub(super) inner: &'a mut S,
    pub(super) tx_bytes: &'a AtomicU64,
    pub(super) rx_bytes: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let added = buf.filled().len().saturating_sub(before);
            if added > 0 {
                self.tx_bytes.fetch_add(added as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

pub(super) struct ActiveCounterGuard<'a>(pub(super) &'a AtomicU64);

impl Drop for ActiveCounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counting_stream_tracks_read_write_and_vectored_bytes() {
        let (mut peer, mut local) = tokio::io::duplex(4096);
        let tx = AtomicU64::new(0);
        let rx = AtomicU64::new(0);

        let mut counted = CountingStream {
            inner: &mut local,
            tx_bytes: &tx,
            rx_bytes: &rx,
        };

        peer.write_all(b"hello world").await.unwrap();
        let mut buf = [0u8; 11];
        counted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello world");
        assert_eq!(tx.load(Ordering::Relaxed), 11);
        assert_eq!(rx.load(Ordering::Relaxed), 0);

        counted.write_all(b"reply").await.unwrap();
        let bufs = [io::IoSlice::new(b"-vec1"), io::IoSlice::new(b"-vec2")];
        let written = counted.write_vectored(&bufs).await.unwrap();
        counted.flush().await.unwrap();
        assert!(written > 0);
        assert_eq!(rx.load(Ordering::Relaxed), 5 + written as u64);

        let mut received = vec![0u8; 5 + written];
        peer.read_exact(&mut received).await.unwrap();
        assert!(received.starts_with(b"reply-vec1"));
    }

    #[test]
    fn active_counter_guard_decrements_on_drop() {
        let active = AtomicU64::new(0);
        active.fetch_add(1, Ordering::Relaxed);
        {
            let _g1 = ActiveCounterGuard(&active);
            active.fetch_add(1, Ordering::Relaxed);
            let _g2 = ActiveCounterGuard(&active);
            assert_eq!(active.load(Ordering::Relaxed), 2);
        }
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }
}
