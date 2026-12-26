//! Windows does not wake a thread that waits in `accept`, so Tokio does the
//! waiting. The accepted connections are ordinary blocking ones.
//!
//! They need no keep-alive: every client is a program on this host, and Windows
//! closes its connections when it ends.
use crate::{dashboard::exclusive_socket, vm::simple::config::is_loopback_only};
use std::{
    io::{self, ErrorKind},
    net::{SocketAddr, TcpStream},
};
use tokio::{net::TcpListener, runtime::Runtime};
use tokio_util::sync::CancellationToken;

pub(super) struct Listener {
    socket: TcpListener,
    closed: CancellationToken,
    /// Drives the socket, so it is dropped after it.
    runtime: Runtime,
}

impl Listener {
    /// Refuses what the configuration refuses already, so that no other caller
    /// can ever open a port to the network.
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        if !is_loopback_only(address) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let entered = runtime.enter();
        let socket = exclusive_socket(address)?;
        drop(entered);
        Ok(Self {
            socket,
            closed: CancellationToken::new(),
            runtime,
        })
    }

    /// Wait for the next client, or for [`Self::close`], which is an error.
    pub fn accept(&self) -> io::Result<TcpStream> {
        let (client, _) = self
            .runtime
            .block_on(self.closed.run_until_cancelled(self.socket.accept()))
            .unwrap_or_else(|| Err(ErrorKind::ConnectionAborted.into()))?;
        let client = client.into_std()?;
        client.set_nonblocking(false)?;
        Ok(client)
    }

    /// Windows itself refuses new clients once this is dropped.
    pub fn close(&self) {
        self.closed.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_but_an_unprivileged_port_on_the_loopback_address_is_opened() {
        for address in [
            "0.0.0.0:20080",
            "[::]:20080",
            "[::1]:20080",
            "127.0.0.2:20080",
            "192.168.1.5:20080",
            "127.0.0.1:1023",
            "127.0.0.1:0",
        ] {
            let refused = Listener::bind(address.parse().unwrap()).err().unwrap();
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{address}");
        }
    }
}
