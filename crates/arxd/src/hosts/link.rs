//! Opt-in, one-hop link from a controller to one worker on a private network.
//!
//! The controller dials; the worker never does. Every connection is mutual
//! TLS 1.3 under the worker's own CA and carries one request. An invitation is a
//! short-lived client certificate that can only be exchanged, once, for the
//! controller's own certificate. This link shares no keys, grants or code paths
//! with the cluster. Nothing here retries, and nothing logs.
use super::{Reply, Request};
use anyhow::{Context, Result, anyhow, ensure};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use state::{Access, Peer};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

mod pki;
mod state;
#[cfg(test)]
mod tests;
mod wire;

/// For the handshake plus the request, and separately for sending the reply.
const IO_BUDGET: Duration = Duration::from_secs(10);
const PAIR_BUDGET: Duration = Duration::from_secs(30);
/// Fits inside the ten seconds a stopping service gives its listeners.
const DRAIN_BUDGET: Duration = Duration::from_secs(8);
/// Connections that have not finished their request yet.
const PENDING: usize = 16;
/// Requests in the handler. Long calls cannot take the pending places.
const CALLS: usize = 8;

/// Receives the authenticated controller alias and its request. It must bound
/// its own work; it keeps running if the controller disconnects.
pub(super) type Handler =
    Arc<dyn Fn(String, Request) -> Pin<Box<dyn Future<Output = Reply> + Send>> + Send + Sync>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    #[serde(with = "state::hexed")]
    request: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Paired {
    #[serde(with = "state::hexed")]
    certificate: Vec<u8>,
}

fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            // 100.64.0.0/10 is Tailscale's range.
            ip.is_loopback() || ip.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

pub(super) fn private_address(address: SocketAddr) -> Result<()> {
    ensure!(
        private_ip(address.ip()) && address.port() >= 1024,
        "a private or loopback address with a port from 1024 is required"
    );
    Ok(())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| anyhow!("host link state failed"))?
}

/// Creates this host's CA. Keeps a valid existing one.
pub(super) fn init(root: &Path) -> Result<()> {
    state::init(root)
}

/// Writes a one-use invitation that expires after 15 minutes. The file is a
/// secret; `alias` is this worker's name for the controller.
pub(super) fn invite(root: &Path, listen: SocketAddr, alias: &str, file: &Path) -> Result<()> {
    state::invite(root, listen, alias, file, state::now()?)
}

/// Ends the outstanding invitation and the access of one inbound controller.
/// A request that already reached the handler still finishes.
pub(super) fn revoke(root: &Path, alias: &str) -> Result<()> {
    state::revoke(root, alias)
}

/// Pairs with the worker in the invitation. The new private key stays here.
pub(super) async fn connect(root: &Path, alias: &str, file: &Path) -> Result<()> {
    let (root, alias, file) = (root.to_owned(), alias.to_owned(), file.to_owned());
    let (root, alias, invitation) = blocking(move || {
        let invitation = state::invitation(&root, &alias, &file)?;
        Ok((root, alias, invitation))
    })
    .await?;
    let key = pki::new_key()?;
    let pair = Pair {
        request: pki::request(&key)?,
    };
    let paired: Paired = timeout(PAIR_BUDGET, exchange(&invitation, &pair))
        .await
        .map_err(|_| anyhow!("the host did not finish pairing in time"))?
        .context("the host is unreachable, or the invitation expired or was already used")?;
    let peer = Peer {
        certificate: paired.certificate,
        key: key.serialize_der(),
        ..invitation
    };
    // Refuses a certificate that does not belong to the new key.
    pki::client(&peer)?;
    blocking(move || state::save_peer(&root, &alias, &peer)).await
}

/// Sends one request. After any error the outcome on the worker is unknown.
pub(super) async fn call(
    root: &Path,
    alias: &str,
    request: &Request,
    budget: Duration,
) -> Result<Reply> {
    let (root, alias) = (root.to_owned(), alias.to_owned());
    timeout(budget, async {
        let peer = blocking(move || state::peer(&root, &alias)).await?;
        exchange(&peer, request).await
    })
    .await
    .map_err(|_| anyhow!("the host did not answer in time"))?
}

async fn exchange<T: DeserializeOwned>(peer: &Peer, message: &impl Serialize) -> Result<T> {
    private_address(peer.address)?;
    let tls = TlsConnector::from(pki::client(peer)?);
    let name = ServerName::try_from(peer.name.clone())?;
    let mut stream = timeout(IO_BUDGET, async {
        let tcp = TcpStream::connect(peer.address).await?;
        let _ = tcp.set_nodelay(true);
        let stream = tls.connect(name, tcp).await?;
        ensure!(
            stream.get_ref().1.alpn_protocol() == Some(pki::PROTOCOL),
            "host protocol"
        );
        anyhow::Ok(stream)
    })
    .await??;
    // Only the verified worker sees the message.
    timeout(
        IO_BUDGET,
        wire::send(&mut stream, message, wire::REQUEST_MAX),
    )
    .await??;
    wire::receive(&mut stream, wire::REPLY_MAX).await
}

fn bind(listen: SocketAddr) -> impl Future<Output = std::io::Result<TcpListener>> {
    #[cfg(windows)]
    return std::future::ready(crate::dashboard::exclusive_socket(listen));
    #[cfg(not(windows))]
    TcpListener::bind(listen)
}

/// Bind before advertising the local endpoint or starting an app. A bad
/// address, port conflict or missing CA must leave no half-started host.
pub(super) async fn prepare(
    root: PathBuf,
    listen: SocketAddr,
    stop: crate::service::Shutdown,
    handler: Handler,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    private_address(listen)?;
    let worker = Worker::load(root, stop, handler).await?;
    Ok(worker.run(bind(listen).await?))
}

struct Worker {
    root: PathBuf,
    authority: pki::Authority,
    tls: TlsAcceptor,
    calls: Semaphore,
    stop: crate::service::Shutdown,
    handler: Handler,
}

enum Work {
    Pair(Pair),
    /// `None` is an unreadable request from an admitted controller.
    Call(Option<Box<Request>>),
}

struct Admitted {
    stream: TlsStream<TcpStream>,
    alias: String,
    certificate: pki::Fingerprint,
    work: Work,
}

impl Worker {
    async fn load(
        root: PathBuf,
        stop: crate::service::Shutdown,
        handler: Handler,
    ) -> Result<Arc<Self>> {
        blocking(move || {
            let authority = state::authority(&root)?;
            Ok(Arc::new(Self {
                tls: TlsAcceptor::from(authority.server()?),
                root,
                authority,
                calls: Semaphore::new(CALLS),
                stop,
                handler,
            }))
        })
        .await
    }

    async fn run(self: Arc<Self>, socket: TcpListener) -> Result<()> {
        let pending = Arc::new(Semaphore::new(PENDING));
        let mut tasks = JoinSet::new();
        let mut failures = 0;
        let result = loop {
            tokio::select! {
                biased;
                () = self.stop.cancelled() => break Ok(()),
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = socket.accept() => match accepted {
                    Ok((tcp, from)) => {
                        failures = 0;
                        // Without a free place the connection just closes.
                        if private_ip(from.ip())
                            && let Ok(place) = pending.clone().try_acquire_owned()
                        {
                            tasks.spawn(self.clone().connection(tcp, place));
                        }
                    }
                    // One failed peer or a short lack of handles is no reason to stop.
                    Err(_) if failures < 20 => {
                        failures += 1;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(_) => break Err(anyhow!("the host listener failed")),
                }
            }
        };
        drop(socket);
        let drained = timeout(DRAIN_BUDGET, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.shutdown().await;
        }
        result?;
        drained.map_err(|_| anyhow!("a connected request was cut off at shutdown"))
    }

    async fn connection(self: Arc<Self>, tcp: TcpStream, place: OwnedSemaphorePermit) {
        let admitted = tokio::select! {
            biased;
            () = self.stop.cancelled() => return,
            admitted = timeout(IO_BUDGET, self.admit(tcp)) => admitted,
        };
        // A peer that is not admitted learns nothing about the reason.
        let Ok(Ok(Admitted {
            mut stream,
            alias,
            certificate,
            work,
        })) = admitted
        else {
            return;
        };
        match work {
            Work::Pair(pair) => {
                if let Ok(paired) = self.clone().pair(alias, certificate, pair).await {
                    reply(&mut stream, &paired).await;
                }
            }
            Work::Call(request) => {
                // The link itself answers Refused only if the handler never ran.
                let call = self.calls.try_acquire().ok();
                let answer = match (request, &call) {
                    (Some(request), Some(_)) if !self.stop.is_cancelled() => {
                        drop(place);
                        (self.handler)(alias, *request).await
                    }
                    _ => Reply::Refused,
                };
                reply(&mut stream, &answer).await;
            }
        }
    }

    /// Reads nothing before the handshake proved a current certificate, and
    /// checks it again after the request arrived.
    async fn admit(&self, tcp: TcpStream) -> Result<Admitted> {
        let _ = tcp.set_nodelay(true);
        let mut stream = self.tls.accept(tcp).await?;
        let (alias, certificate) = pki::caller(stream.get_ref().1)?;
        let access = self.access(&alias, certificate).await?;
        let work = match access {
            Access::Pair => Work::Pair(wire::receive(&mut stream, wire::REQUEST_MAX).await?),
            Access::Call => Work::Call(
                wire::receive(&mut stream, wire::REQUEST_MAX)
                    .await
                    .ok()
                    .map(Box::new),
            ),
        };
        ensure!(
            self.access(&alias, certificate).await? == access,
            "access changed"
        );
        Ok(Admitted {
            stream,
            alias,
            certificate,
            work,
        })
    }

    async fn access(&self, alias: &str, certificate: pki::Fingerprint) -> Result<Access> {
        let (root, alias) = (self.root.clone(), alias.to_owned());
        blocking(move || state::access(&root, &alias, certificate, state::now()?)).await
    }

    async fn pair(
        self: Arc<Self>,
        alias: String,
        invitation: pki::Fingerprint,
        pair: Pair,
    ) -> Result<Paired> {
        blocking(move || {
            let certificate = state::redeem(
                &self.root,
                &self.authority,
                &alias,
                invitation,
                &pair.request,
                state::now()?,
            )?;
            Ok(Paired { certificate })
        })
        .await
    }
}

/// The controller treats a missing reply as an unknown outcome.
async fn reply(stream: &mut TlsStream<TcpStream>, value: &impl Serialize) {
    let _ = timeout(IO_BUDGET, wire::send(stream, value, wire::REPLY_MAX)).await;
}
