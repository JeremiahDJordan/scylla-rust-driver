//! Splitting a connection's stream into halves for its reader and writer tasks.

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(any(test, feature = "openssl-010", feature = "rustls-023"))]
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// A stream that can be split into a read half and a write half used by
/// different tasks.
pub(super) trait SplitTransport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type Read: AsyncRead + Unpin + Send + 'static;
    type Write: AsyncWrite + Unpin + Send + 'static;

    fn split_transport(self) -> (Self::Read, Self::Write);
}

/// Plain TCP splits without a lock.
impl SplitTransport for TcpStream {
    type Read = OwnedReadHalf;
    type Write = OwnedWriteHalf;

    fn split_transport(self) -> (Self::Read, Self::Write) {
        self.into_split()
    }
}

// Other streams share a lock between their halves.
#[cfg(test)]
impl SplitTransport for tokio::io::DuplexStream {
    type Read = ReadHalf<Self>;
    type Write = WriteHalf<Self>;

    fn split_transport(self) -> (Self::Read, Self::Write) {
        tokio::io::split(self)
    }
}

#[cfg(feature = "openssl-010")]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> SplitTransport
    for tokio_openssl::SslStream<S>
{
    type Read = ReadHalf<Self>;
    type Write = WriteHalf<Self>;

    fn split_transport(self) -> (Self::Read, Self::Write) {
        tokio::io::split(self)
    }
}

#[cfg(feature = "rustls-023")]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> SplitTransport
    for tokio_rustls::client::TlsStream<S>
{
    type Read = ReadHalf<Self>;
    type Write = WriteHalf<Self>;

    fn split_transport(self) -> (Self::Read, Self::Write) {
        tokio::io::split(self)
    }
}
