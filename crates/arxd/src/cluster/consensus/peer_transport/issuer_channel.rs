use super::*;
use crate::cluster::{
    consensus::issuer_transfer::{Claim, Offer},
    pki::{ca::fingerprint_of, custody::voter_transfer::Wipe},
};
use control::issuer as wire;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio_rustls::server::TlsStream;

pub(super) type ReceiveFuture<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>;

pub(super) trait Receiver: Send + Sync {
    fn check(
        &self,
        claim: Claim,
        sender: AuthenticatedPeer,
        deadline: Instant,
    ) -> ReceiveFuture<'_, Offer>;
    fn install<'a>(
        &'a self,
        claim: Claim,
        sender: AuthenticatedPeer,
        channel: (&'a [u8; 32], &'a [u8], Vec<u8>),
        deadline: Instant,
    ) -> ReceiveFuture<'a, ()>;
}

pub(in crate::cluster::consensus) trait Sender: Send + Sync {
    fn seal<'a>(
        &'a self,
        offer: Offer,
        key: &'a [u8; 32],
        transcript: &'a [u8],
        deadline: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send + 'a;
}

#[cfg(target_os = "linux")]
impl Receiver for &'static super::super::bound_start::Job {
    fn check(
        &self,
        claim: Claim,
        sender: AuthenticatedPeer,
        deadline: Instant,
    ) -> ReceiveFuture<'_, Offer> {
        Box::pin(self.check_issuer_transfer(claim, sender, deadline))
    }

    fn install<'a>(
        &'a self,
        claim: Claim,
        sender: AuthenticatedPeer,
        channel: (&'a [u8; 32], &'a [u8], Vec<u8>),
        deadline: Instant,
    ) -> ReceiveFuture<'a, ()> {
        Box::pin(self.install_voter_custody(claim, sender, channel, deadline))
    }
}

#[cfg(target_os = "linux")]
impl Sender for &'static super::super::bound_start::Job {
    async fn seal<'a>(
        &'a self,
        offer: Offer,
        key: &'a [u8; 32],
        transcript: &'a [u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, Refusal> {
        self.seal_voter_transfer(offer, key, transcript, deadline)
            .await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::cluster::consensus) enum Outcome {
    Installed,
    Unknown,
    Refused,
}

pub(super) async fn receive(
    shared: &Shared,
    resources: &Resources,
    mut stream: TlsStream<TcpStream>,
    sender: AuthenticatedPeer,
    source: SocketAddr,
    deadline: Instant,
) -> Result<(), Refusal> {
    let claim = wire::read_hello(&mut stream).await?;
    let peer = sender
        .authenticated_identity()
        .map_err(|_| Refusal::Identity)?;
    if claim.root != fingerprint_of(resources.credentials.root.as_ref())
        || claim.receiver.0 != resources.node
        || (peer.0, peer.1, *peer.2.as_bytes()) != (claim.cluster, claim.sender.0, claim.sender.1)
    {
        return Err(Refusal::Identity);
    }
    let receiver = shared
        .state
        .lock()
        .map_err(|_| Refusal::Closed)?
        .voter_receiver
        .clone()
        .ok_or(Refusal::NotReady)?;
    check_receiver(shared, deadline, receiver.as_ref(), claim, sender, source).await?;
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| Refusal::Tls)?;
    let transcript = claim.transcript(&challenge);
    let mut key = Wipe([0; 32]);
    stream
        .get_ref()
        .1
        .export_keying_material(&mut key.0[..], ISSUER_EXPORTER_LABEL, Some(&transcript))
        .map_err(|_| Refusal::Tls)?;
    wire::challenge(&mut stream, &challenge).await?;
    let sealed = wire::read_sealed(&mut stream).await?;
    check_receiver(shared, deadline, receiver.as_ref(), claim, sender, source).await?;
    receiver
        .install(claim, sender, (&key.0, &transcript, sealed), deadline)
        .await?;
    drop(key);
    check_receiver(shared, deadline, receiver.as_ref(), claim, sender, source).await?;
    #[cfg(test)]
    if shared.hooks.drop_issuer_ack.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    wire::acknowledge(&mut stream, &challenge).await
}

async fn check_receiver(
    shared: &Shared,
    deadline: Instant,
    receiver: &dyn Receiver,
    claim: Claim,
    sender: AuthenticatedPeer,
    source: SocketAddr,
) -> Result<(), Refusal> {
    before_dispatch(shared, deadline)?;
    let offer = receiver.check(claim, sender, deadline).await?;
    before_dispatch(shared, deadline)?;
    if source.ip() != offer.sender_address.ip() {
        return Err(Refusal::Address);
    }
    Ok(())
}

const CHECKING: u8 = 0;
const UNSPENT: u8 = 1;
const RESERVED: u8 = 2;

pub(super) struct AttemptState {
    disposition: AtomicU8,
}

impl AttemptState {
    fn available(&self) -> bool {
        self.disposition.load(Ordering::SeqCst) == UNSPENT
    }

    fn refuse_or_unknown(&self) -> Outcome {
        match self.disposition.compare_exchange(
            CHECKING,
            UNSPENT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Err(RESERVED) => Outcome::Unknown,
            _ => Outcome::Refused,
        }
    }
}

struct ChallengeCheck(Arc<AttemptState>);

impl ChallengeCheck {
    fn new() -> Self {
        Self(Arc::new(AttemptState {
            disposition: AtomicU8::new(CHECKING),
        }))
    }

    async fn build_once<T>(
        self,
        build: impl Future<Output = Result<T, Refusal>>,
    ) -> Result<T, Refusal> {
        self.0
            .disposition
            .compare_exchange(CHECKING, RESERVED, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| Refusal::Identity)?;
        build.await
    }
}

impl Drop for ChallengeCheck {
    fn drop(&mut self) {
        let _ = self.0.disposition.compare_exchange(
            CHECKING,
            UNSPENT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
}

pub(in crate::cluster::consensus) struct Transfer {
    reply: oneshot::Receiver<Result<(), Refusal>>,
    attempt: Arc<AttemptState>,
    deadline: Instant,
}

impl Transfer {
    pub(in crate::cluster::consensus) async fn outcome(self) -> Outcome {
        match timeout_at(self.deadline, self.reply).await {
            Ok(Ok(Ok(()))) if Instant::now() < self.deadline => Outcome::Installed,
            failure => {
                let outcome = self.attempt.refuse_or_unknown();
                let category = match failure {
                    Ok(Ok(Err(error))) => error.diagnostic_category(),
                    Ok(Err(_)) => "transport",
                    _ => "deadline",
                };
                record("transfer-exchange", category);
                outcome
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn c13_challenge_refusal_is_unspent_and_reserved_failure_is_terminal() {
    let check = ChallengeCheck::new();
    let (complete, reply) = oneshot::channel();
    let outcome = Transfer {
        reply,
        attempt: check.0.clone(),
        deadline: Instant::now(),
    };
    let mut built = 0;
    // Hold the sender at the reservation boundary while the caller expires.
    assert_eq!(outcome.outcome().await, Outcome::Refused);
    assert!(check.0.available());
    assert_eq!(
        check
            .build_once(async {
                built += 1;
                Ok(())
            })
            .await,
        Err(Refusal::Identity),
    );
    drop(complete);
    assert_eq!(built, 0);

    let check = ChallengeCheck::new();
    let state = check.0.clone();
    let (_complete, reply) = oneshot::channel();
    let outcome = Transfer {
        reply,
        attempt: state.clone(),
        deadline: Instant::now(),
    };
    // The sender wins reservation before the caller observes its deadline.
    let (started, entered) = oneshot::channel();
    let build_task = async {
        check
            .build_once(async {
                built += 1;
                started.send(()).unwrap();
                std::future::pending::<Result<(), Refusal>>().await
            })
            .await
    };
    {
        tokio::pin!(build_task);
        tokio::select! {
            _ = &mut build_task => panic!("package construction must be retained"),
            result = entered => result.unwrap(),
        }
        assert_eq!(outcome.outcome().await, Outcome::Unknown);
    }
    assert!(!state.available());
    assert_eq!(built, 1);
}

impl TransportOwner {
    #[cfg(target_os = "linux")]
    pub(in crate::cluster::consensus) fn receive_issuer_transfer(
        &mut self,
        receiver: &'static super::super::bound_start::Job,
    ) -> Result<(), Refusal> {
        let mut state = self.shared.state.lock().map_err(|_| Refusal::Closed)?;
        if state.closed || state.voter_receiver.is_some() {
            return Err(Refusal::Closed);
        }
        if state
            .resources
            .as_ref()
            .is_none_or(|resources| resources.learner.is_none())
        {
            return Err(Refusal::NotReady);
        }
        state.voter_receiver = Some(Arc::new(receiver));
        Ok(())
    }

    pub(in crate::cluster::consensus) fn send_issuer_transfer(
        &self,
        sender: impl Sender + 'static,
        offer: Offer,
    ) -> Result<Transfer, Refusal> {
        let shared = &self.shared;
        let (tx, reply) = oneshot::channel();
        let deadline = Instant::now() + INBOUND_BUDGET;
        let check = ChallengeCheck::new();
        let attempt = check.0.clone();
        let mut state = shared.state.lock().map_err(|_| Refusal::Closed)?;
        for slot in &mut state.voter_transfers {
            if slot.as_ref().is_some_and(|(_, state)| state.available()) {
                *slot = None;
            }
        }
        let target = offer.claim.receiver.0;
        if state
            .voter_transfers
            .iter()
            .flatten()
            .any(|(id, _)| *id == target)
        {
            return Err(Refusal::Identity);
        }
        let free = state
            .voter_transfers
            .iter()
            .position(Option::is_none)
            .ok_or(Refusal::Busy)?;
        let admission = shared.admission(&mut state);
        let join_errors = if state.closed {
            Vec::new()
        } else {
            std::mem::take(&mut state.join_errors)
        };
        if let Ok(admission) = admission {
            state.voter_transfers[free] = Some((target, attempt.clone()));
            let shared = shared.clone();
            state.tasks.spawn(async move {
                let result = timeout_at(
                    deadline,
                    send(&shared, admission, sender, offer, deadline, check),
                )
                .await
                .unwrap_or(Err(Refusal::Deadline));
                let _ = tx.send(result);
            });
        } else {
            let refusal = admission.err().expect("refused admission");
            drop(state);
            drop(join_errors);
            return Err(refusal);
        }
        drop(state);
        drop(join_errors);
        Ok(Transfer {
            reply,
            attempt,
            deadline,
        })
    }
}

async fn send(
    shared: &Shared,
    admission: Admission,
    sender: impl Sender,
    offer: Offer,
    deadline: Instant,
    check: ChallengeCheck,
) -> Result<(), Refusal> {
    let Admission {
        resources,
        connection: _connection,
        handshake,
    } = admission;
    let claim = offer.claim;
    if resources.learner.is_some()
        || resources.node != claim.sender.0
        || resources.cluster != claim.cluster
        || fingerprint_of(resources.credentials.root.as_ref()) != claim.root
    {
        return Err(Refusal::Identity);
    }
    before_dispatch(shared, deadline)?;
    let config = resources.outbound_tls_config(claim.receiver.0)?;
    let socket = TcpStream::connect(offer.receiver_address)
        .await
        .map_err(|_| Refusal::Tls)?;
    if socket.local_addr().map_err(|_| Refusal::Address)?.ip() != offer.sender_address.ip()
        || socket.peer_addr().map_err(|_| Refusal::Address)? != offer.receiver_address
    {
        return Err(Refusal::Address);
    }
    let mut stream = TlsConnector::from(config)
        .connect_with(
            ServerName::try_from(verify::SERVER_NAME).map_err(|_| Refusal::Tls)?,
            socket,
            |connection| connection.set_buffer_limit(Some(SEND_BUFFER)),
        )
        .await
        .map_err(|_| Refusal::Tls)?;
    let peer = AuthenticatedPeer::from_client(stream.get_ref().1)
        .and_then(AuthenticatedPeer::authenticated_identity)
        .map_err(|_| Refusal::Identity)?;
    drop(handshake);
    if (peer.0, peer.1, *peer.2.as_bytes()) != (claim.cluster, claim.receiver.0, claim.receiver.1) {
        return Err(Refusal::Identity);
    }
    resources
        .registry
        .authorize(peer.0, peer.1, peer.2, deadline, "transfer-client")
        .await
        .map_err(|_| Refusal::Identity)?;
    before_dispatch(shared, deadline)?;
    wire::hello(&mut stream, claim).await?;
    let challenge = wire::read_challenge(&mut stream).await?;
    let transcript = claim.transcript(&challenge);
    let mut key = Wipe([0; 32]);
    stream
        .get_ref()
        .1
        .export_keying_material(&mut key.0[..], ISSUER_EXPORTER_LABEL, Some(&transcript))
        .map_err(|_| Refusal::Tls)?;
    before_dispatch(shared, deadline)?;
    let sealed = check
        .build_once(async { sender.seal(offer, &key.0, &transcript, deadline).await })
        .await?;
    drop(key);
    before_dispatch(shared, deadline)?;
    wire::sealed(&mut stream, &sealed).await?;
    wire::read_acknowledgement(&mut stream, &challenge).await?;
    resources
        .registry
        .authorize(peer.0, peer.1, peer.2, deadline, "transfer-client")
        .await
        .map_err(|_| Refusal::Identity)?;
    before_dispatch(shared, deadline)
}
