//! Ordinary blocking sockets.
use rustix::net::sockopt;
use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

pub(super) struct Listener(TcpListener);

/// A client whose machine has vanished would otherwise keep its place forever.
fn keep_alive(client: &TcpStream) -> rustix::io::Result<()> {
    sockopt::set_tcp_keepidle(client, Duration::from_mins(1))?;
    sockopt::set_tcp_keepintvl(client, Duration::from_secs(15))?;
    sockopt::set_tcp_keepcnt(client, 4)?;
    sockopt::set_socket_keepalive(client, true)
}

impl Listener {
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        TcpListener::bind(address).map(Self)
    }

    /// Wait for the next client, or for [`Self::close`], which is an error.
    pub fn accept(&self) -> io::Result<TcpStream> {
        let (client, _) = self.0.accept()?;
        let _ = keep_alive(&client);
        Ok(client)
    }

    /// This wakes a thread that waits in `accept`, and the kernel refuses new
    /// clients from now on.
    pub fn close(&self) {
        let _ = rustix::net::shutdown(&self.0, rustix::net::Shutdown::Both);
    }
}
