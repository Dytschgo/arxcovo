//! Inbound connections of the static VM (ADR 0105). This is the only code in
//! simple mode that listens on a network socket, and only on the addresses in
//! the owner's configuration, which are private ones, while the VM runs.
use super::{config::Forward, egress::Port};
use anyhow::{Context, Result};
use arx_guest::simple::{
    egress::Link,
    ingress::{forward, open},
};
use rustix::net::sockopt;
use std::{
    io::ErrorKind,
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Arc, Mutex, PoisonError, Weak},
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Default)]
struct Open {
    closing: bool,
    clients: Vec<Weak<TcpStream>>,
}

struct Shared {
    listeners: Vec<(TcpListener, u16)>,
    open: Mutex<Open>,
}

/// The listeners. Dropping it closes them and every connection.
pub(super) struct Inbound {
    shared: Arc<Shared>,
    /// Ends the link to the VM.
    hang_up: Option<Box<dyn Fn() + Send>>,
    threads: Vec<JoinHandle<()>>,
}

/// A client whose machine has vanished would otherwise keep its place forever.
fn keep_alive(client: &TcpStream) -> rustix::io::Result<()> {
    sockopt::set_tcp_keepidle(client, Duration::from_mins(1))?;
    sockopt::set_tcp_keepintvl(client, Duration::from_secs(15))?;
    sockopt::set_tcp_keepcnt(client, 4)?;
    sockopt::set_socket_keepalive(client, true)
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// False if it is too late for `client`.
    fn admit(&self, client: &Arc<TcpStream>) -> bool {
        let mut open = self.lock();
        open.clients.retain(|client| client.strong_count() > 0);
        open.clients.push(Arc::downgrade(client));
        !open.closing
    }

    fn close(&self) {
        let clients = {
            let mut open = self.lock();
            open.closing = true;
            std::mem::take(&mut open.clients)
        };
        for (listener, _) in &self.listeners {
            // On Linux this wakes a thread that waits in `accept`, and the
            // kernel refuses new clients from now on.
            let _ = rustix::net::shutdown(listener, rustix::net::Shutdown::Both);
        }
        for client in clients.iter().filter_map(Weak::upgrade) {
            let _ = client.shutdown(Shutdown::Both);
        }
    }

    /// Hand every client of one listener to the VM.
    fn accept(self: &Arc<Self>, at: usize, link: &Arc<Link>) {
        let (listener, guest_port) = &self.listeners[at];
        let guest_port = *guest_port;
        // Beyond the limit, clients wait in the listener's queue.
        while link.vacancy() && !self.lock().closing {
            let Ok((client, _)) = listener.accept() else {
                // Closed, out of descriptors, or a client that has left.
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let client = Arc::new(client);
            if !self.admit(&client) {
                return;
            }
            let _ = keep_alive(&client);
            let Ok(stream) = open(link) else { return };
            // Without a thread, both ends of the connection are dropped.
            let _ = thread::Builder::new()
                .name("simple-vm-client".into())
                .spawn(move || forward(&stream, &client, guest_port));
        }
    }
}

impl Inbound {
    /// Take every address. Clients wait until [`Self::attach`].
    pub fn bind(forwards: &[Forward]) -> Result<Self> {
        let listeners = forwards
            .iter()
            .map(|Forward { listen, guest_port }| {
                let listener = TcpListener::bind(listen)
                    .with_context(|| format!("cannot listen on {listen}"))?;
                Ok((listener, *guest_port))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            shared: Arc::new(Shared {
                listeners,
                open: Mutex::default(),
            }),
            hang_up: None,
            threads: Vec::new(),
        })
    }

    /// Serve the clients through `port`. The guest must have opened its end:
    /// firmware could swallow what is written before.
    pub fn attach(&mut self, port: impl Port) -> Result<()> {
        let link = Link::new(port.share()?);
        let (reader, ended) = (port.share()?, port.share()?);
        self.hang_up = Some(Box::new(move || port.close()));
        let (running, shared) = (link.clone(), self.shared.clone());
        self.threads.push(
            thread::Builder::new()
                .name("simple-vm-ingress".into())
                .spawn(move || {
                    // Any other error only means that the machine is gone.
                    if running
                        .run(reader, None)
                        .is_err_and(|error| error.kind() == ErrorKind::InvalidData)
                    {
                        eprintln!("arxd: static VM ingress ended: the guest broke its protocol");
                    }
                    ended.close();
                    shared.close();
                })?,
        );
        for at in 0..self.shared.listeners.len() {
            let (shared, link) = (self.shared.clone(), link.clone());
            self.threads.push(
                thread::Builder::new()
                    .name("simple-vm-listen".into())
                    .spawn(move || shared.accept(at, &link))?,
            );
        }
        Ok(())
    }
}

impl Drop for Inbound {
    /// The addresses are free again when this returns.
    fn drop(&mut self) {
        self.shared.close();
        if let Some(hang_up) = &self.hang_up {
            hang_up();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
