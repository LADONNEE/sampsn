//! Who is on the other end of a connection, for the HTTP and gRPC handlers.
//!
//! Plain TCP fills in the address only. A transport that authenticates callers (the Enterprise
//! edition's mutual TLS with SPIFFE) also fills in the verified SPIFFE ID, by handing its
//! connections to [`PeerListener`].

use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::mpsc,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerInfo {
    pub addr: Option<SocketAddr>,
    /// SPIFFE ID from a verified client certificate, e.g. `spiffe://acme.com/agent/o2c-assistant`.
    pub spiffe_id: Option<String>,
}

/// A connection that knows its verified peer.
pub trait HasPeer {
    fn peer(&self) -> &PeerInfo;
}

/// `axum::serve` listener over connections accepted (and authenticated) elsewhere.
pub struct PeerListener<S> {
    rx: mpsc::Receiver<S>,
    local: SocketAddr,
}

impl<S> PeerListener<S> {
    pub fn new(rx: mpsc::Receiver<S>, local: SocketAddr) -> Self {
        Self { rx, local }
    }
}

impl<S> axum::serve::Listener for PeerListener<S>
where
    S: HasPeer + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Io = S;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            if let Some(s) = self.rx.recv().await {
                let addr = s.peer().addr.unwrap_or(self.local);
                return (s, addr);
            }
            // The accept task never ends; if it did, park instead of spinning.
            std::future::pending::<()>().await;
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

impl<S> axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, PeerListener<S>>> for PeerInfo
where
    S: HasPeer + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, PeerListener<S>>) -> Self {
        stream.io().peer().clone()
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TcpListener>> for PeerInfo {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TcpListener>) -> Self {
        PeerInfo {
            addr: Some(*stream.remote_addr()),
            spiffe_id: None,
        }
    }
}
