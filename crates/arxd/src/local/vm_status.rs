//! Which simple-mode VMs there are (ADR 0105), from a foreground `arxd` in that
//! mode to the owner's dashboard, which is another process of the same login.
//!
//! It has a socket or pipe of its own, apart from the MCP endpoint, with the
//! same checks of the login at both ends and no token. The server writes one
//! bounded frame to each connection, reads nothing and closes it. So nothing can
//! be asked for or changed here.
use super::{ClientConfig, platform};
use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use std::{path::Path, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Names the protocol; its last byte is the version. The payload's length
/// follows as four bytes, the highest first, and then the payload.
const HEADER: [u8; 8] = *b"ARXSVMS1";
const PAYLOAD_LIMIT: usize = 4096;
/// For a whole lookup, from the connection to the end of the frame.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(1);
const ID_LENGTH: usize = 32;
/// The longest that a temporary VM may live.
const MAX_LIFETIME_S: u32 = 4 * 60 * 60;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Temporary,
    Static,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Starting,
    Running,
    Stopping,
    Stopped,
    CleanupFailed,
}

/// All that leaves simple mode here, and what the dashboard's API shows of it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Vm {
    pub id: String,
    pub kind: Kind,
    pub state: State,
    pub vcpus: u32,
    #[serde(rename = "memoryMiB")]
    pub memory_mib: u32,
    #[serde(rename = "diskGiB")]
    pub disk_gib: u32,
    pub internet: bool,
    /// `None` for the static VM, which is kept.
    #[serde(rename = "expiresInSeconds", deserialize_with = "stated")]
    pub expires_in_seconds: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    vms: Vec<Vm>,
}

/// `null` is an answer; a missing field is not.
fn stated<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    Option::deserialize(deserializer)
}

impl Vm {
    fn is_valid(&self) -> bool {
        let of_its_kind = match self.kind {
            Kind::Temporary => {
                self.state != State::Stopped
                    && self
                        .expires_in_seconds
                        .is_some_and(|seconds| seconds <= MAX_LIFETIME_S)
            }
            Kind::Static => self.state != State::CleanupFailed && self.expires_in_seconds.is_none(),
        };
        of_its_kind
            && self.id.len() == ID_LENGTH
            && self
                .id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && (2..=8).contains(&self.vcpus)
            && (1024..=8192).contains(&self.memory_mib)
            // A static disk that the owner has made larger still counts.
            && (1..=16_384).contains(&self.disk_gib)
    }
}

/// Both ends hold to this: at most one VM of each kind, and each of them valid.
fn check(vms: &[Vm]) -> Result<()> {
    let one_of_each = match vms {
        [] | [_] => true,
        [first, second] => first.kind != second.kind && first.id != second.id,
        _ => false,
    };
    ensure!(
        one_of_each && vms.iter().all(Vm::is_valid),
        "invalid VM status"
    );
    Ok(())
}

/// What can be said about an address from its text alone. Its directory and its
/// peer are checked whenever it is bound or connected to.
pub(crate) fn check_address(address: &str) -> Result<()> {
    #[cfg(windows)]
    platform::validate_address(address)?;
    #[cfg(unix)]
    ensure!(
        address.len() <= 100
            && address
                .strip_prefix('/')
                .is_some_and(|path| path.split('/').all(|part| !matches!(part, "" | "." | ".."))),
        "a VM status address must be an absolute socket path of at most 100 bytes"
    );
    ensure!(
        !same_endpoint(
            crate::service::layout::Layout::system()?.endpoint(),
            address
        ),
        "the installed service's endpoint is reserved"
    );
    Ok(())
}

/// Windows pipe names ignore case.
pub(crate) fn same_endpoint(endpoint: &Path, address: &str) -> bool {
    if cfg!(windows) {
        endpoint
            .to_str()
            .is_none_or(|endpoint| endpoint.eq_ignore_ascii_case(address))
    } else {
        endpoint == Path::new(address)
    }
}

/// The VMs that the `arxd` at `address` has at this moment. `None` if there is no
/// valid answer in time, whatever the reason.
pub(crate) async fn fetch(address: &str) -> Option<Vec<Vm>> {
    let lookup = async {
        let identity = super::vm_supervisor_identity()?;
        read(address, identity).await
    };
    tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
        .await
        .ok()?
        .ok()
}

/// `identity` is the login that has to be at the other end.
async fn read(address: &str, identity: String) -> Result<Vec<Vm>> {
    let stream = platform::connect(&ClientConfig {
        address: address.to_owned(),
        expected_server_identity: identity,
        // Connecting checks the address and the peer. This protocol has no
        // credential, and the client sends nothing at all.
        token: String::new(),
    })
    .await?;
    decode(stream).await
}

async fn decode(mut stream: impl AsyncRead + Unpin) -> Result<Vec<Vm>> {
    let mut header = [0; HEADER.len()];
    stream.read_exact(&mut header).await?;
    ensure!(header == HEADER, "not this version of the VM status");
    let length = usize::try_from(stream.read_u32().await?)?;
    ensure!(length <= PAYLOAD_LIMIT, "VM status too large");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    ensure!(stream.read(&mut [0]).await? == 0, "more than one VM status");
    let Payload { vms } = serde_json::from_slice(&payload)?;
    check(&vms)?;
    Ok(vms)
}

/// Simple mode exists only on some platforms, the dashboard on all of them.
#[cfg(any(test, all(any(target_os = "linux", windows), target_arch = "x86_64")))]
mod server {
    use super::{Duration, HEADER, PAYLOAD_LIMIT, Payload, Result, Vm, check, ensure};
    use crate::local::{Acceptor, Endpoint};
    use tokio::io::{AsyncWrite, AsyncWriteExt};

    /// For one connection, including the wait for the VMs' locks.
    const ANSWER_TIMEOUT: Duration = Duration::from_secs(1);
    /// Until the locks are tried again.
    const RETRY: Duration = Duration::from_millis(10);
    /// At a time. The dashboard makes fewer.
    pub(super) const CONNECTIONS: usize = 8;
    /// After a peer that was turned away.
    const PAUSE: Duration = Duration::from_millis(25);

    /// Only the login that runs `arxd` can connect.
    pub(crate) fn endpoint(address: &str) -> Result<Endpoint> {
        Ok(Endpoint {
            address: address.to_owned(),
            client_identity: crate::local::vm_supervisor_identity()?,
        })
    }

    pub(super) fn encode(vms: Vec<Vm>) -> Result<Vec<u8>> {
        check(&vms)?;
        let payload = serde_json::to_vec(&Payload { vms })?;
        ensure!(payload.len() <= PAYLOAD_LIMIT, "VM status too large");
        let length = u32::try_from(payload.len())?;
        Ok([&HEADER[..], &length.to_be_bytes(), &payload].concat())
    }

    /// `vms` is called for each connection. It must not block: `None` means that
    /// the VMs are busy, and it is asked again until the connection's time is up.
    async fn answer(
        mut stream: impl AsyncWrite + Unpin,
        vms: impl Fn() -> Option<Vec<Vm>> + Send + Sync,
    ) {
        // A peer without an answer learns no reason.
        let _ = tokio::time::timeout(ANSWER_TIMEOUT, async move {
            let vms = loop {
                if let Some(vms) = vms() {
                    break vms;
                }
                tokio::time::sleep(RETRY).await;
            };
            stream.write_all(&encode(vms)?).await?;
            stream.shutdown().await?;
            anyhow::Ok(())
        })
        .await;
    }

    /// Answer until `stop`, or until the listener fails. By its return the
    /// listener is dropped and every connection has ended.
    pub(crate) async fn serve(
        mut listener: impl Acceptor,
        vms: impl Fn() -> Option<Vec<Vm>> + Clone + Send + Sync + 'static,
        stop: crate::service::Shutdown,
    ) -> Result<()> {
        let mut answers = tokio::task::JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break Ok(()),
                Some(_) = answers.join_next(), if !answers.is_empty() => {}
                stream = listener.accept() => {
                    let stream = match stream {
                        Ok(stream) => stream,
                        Err(error) => break Err(error),
                    };
                    if let Some(stream) = stream.filter(|_| answers.len() < CONNECTIONS) {
                        answers.spawn(answer(stream, vms.clone()));
                    } else {
                        tokio::time::sleep(PAUSE).await;
                    }
                }
            }
        };
        drop(listener);
        answers.shutdown().await;
        result
    }
}
#[cfg(any(test, all(any(target_os = "linux", windows), target_arch = "x86_64")))]
pub(crate) use server::{endpoint, serve};

#[cfg(test)]
pub(crate) mod tests;
