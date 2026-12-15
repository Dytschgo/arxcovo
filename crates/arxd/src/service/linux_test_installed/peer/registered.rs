//! The registered M1 pair (supervisor side) and link (actor side) as P2 lane authorities,
//! and the two hooks the approved frozen hunks call (ADR 0101 (c) and A, D2-2 C3).
//! **Unverified on real hardware.**
//!
//! - [`PairAuthority`] / [`accept_lane`]: the supervisor authenticates every accepted lane
//!   (request, authority, control) **before any protocol byte**: `SO_PASSCRED` was armed on
//!   the listener before `listen` (inherited, read back here), the peer's `SO_PEERCRED` and
//!   `SO_PEERPIDFD` are the registered birth child as the owner, the manager confirms both
//!   original handles, and the pair's live self-census holds. The lane keeps that original
//!   peer pidfd.
//! - [`LinkAuthority`] / [`connect_lane`] / [`connect_authority`]: the actor's mirror on
//!   each connect, every lane (the dedicated authority socket included) armed before
//!   `connect` and fully validated by the manager at connect.
//! - [`ChannelLink`]: `installed.rs`'s `Channel` validity. It requires `SO_PASSCRED` on the
//!   dedicated authority socket before any traffic, retains both sockets' original peer
//!   pidfds, binds the registration generation and pins the issuer view of its first
//!   verified grant. Each `exchange` shortens the operation's **shared** cutoff to
//!   `min(enclosing, entry + 2 s)` before the mutex wait, re-queries the manager under that
//!   same absolute cutoff, uses credential-checked spans, and re-checks the original context
//!   after its last census. A failed or abandoned exchange retires the channel (latch and
//!   shutdown) before its mutex unlocks.
//! - [`ScopeSource`] / [`ScopeHook`]: `scope.rs`'s protected evidence source. The service
//!   sample comes from authenticated registration evidence and the retained original peer
//!   pidfd, never from cross-UID procfs. Scope return binds the observed issuer view and
//!   re-checks the original context after its final census.
//!
//! Production has no unregistered fallback: without a published link both hooks refuse.
//! Only `#[cfg(test)]` builds accept a socket-only channel so the frozen socketpair tests
//! keep exercising credentials, framing and deadlines.
#![forbid(unsafe_code)]

use super::{
    EXCHANGE_LIMIT, IssuerView, Latch, OperationContext, PayloadFault, Revocation, Sender,
    VERB_GRANT, grant_view, payload_fault, shortened,
    wire::{self, PeerStream, SpanIo},
};
use anyhow::{Context, Result, ensure};
use arxcovo_b1::net;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

/// The most one manager re-query may take out of an operation's budget.
pub(crate) const MANAGER_BUDGET: Duration = Duration::from_secs(2);
/// The lock-wait slice of a bounded authority mutex acquisition.
const LOCK_SLICE: Duration = Duration::from_millis(1);

/// `fresh` (a peer pidfd just taken from a socket) names the same task as the retained
/// original `held`.
fn same_task(fresh: &OwnedFd, held: BorrowedFd<'_>) -> Result<()> {
    ensure!(
        net::pidfd_identity(fresh)? == net::pidfd_identity(held)?,
        "lane peer is not the original task"
    );
    Ok(())
}

/// The absolute manager cutoff of an operation ending at `until`: `until`, or
/// [`MANAGER_BUDGET`] from now if that is earlier. It is an instant, never a duration, so
/// whatever runs before the manager query spends it rather than restarting it.
pub(crate) fn manager_cutoff(until: Instant) -> Result<Instant> {
    let now = Instant::now();
    ensure!(now < until, "lane deadline");
    Ok(now
        .checked_add(MANAGER_BUDGET)
        .map_or(until, |cap| cap.min(until)))
}

/// One manager confirmation under the caller's absolute `until` (ADR 0101 (c), D2-2 C3).
/// The manager cutoff is fixed as an absolute instant before `prepare` (the census that
/// yields the original handle to confirm) runs, and `query` receives that same instant,
/// never a duration sampled earlier. A `prepare` that spends the remaining budget refuses
/// here, before `query` (and so any bus call) starts; `query` bounds every bus wait by the
/// cutoff itself.
///
/// # Errors
///
/// An expired `until`, `prepare`'s refusal, a cutoff spent by `prepare`, or `query`'s.
pub(crate) fn manager_confirm<H, T>(
    until: Instant,
    prepare: impl FnOnce() -> Result<H>,
    query: impl FnOnce(H, Instant) -> Result<T>,
) -> Result<T> {
    let cutoff = manager_cutoff(until)?;
    let handle = prepare()?;
    ensure!(
        Instant::now() < cutoff,
        "manager cutoff spent before the query"
    );
    query(handle, cutoff)
}

/// The socket has neither hung up nor failed (no unread data is not checked here).
pub(crate) fn socket_live(socket: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(
        socket,
        PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR,
    )];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
}

/// The registration facts of the supervisor side, from authenticated records 1–9.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PairFacts {
    pub(crate) owner: (u32, u32),
    /// The birth child as the owner after its final credential transition.
    pub(crate) child: Sender,
    pub(crate) child_start: u64,
    /// `(dev, ino)` of the held `arxd` image the child runs.
    pub(crate) child_image: (u64, u64),
    pub(crate) launch_id: [u8; 16],
    /// The manager invocation of `arxd.service`.
    pub(crate) invocation: [u8; 16],
    pub(crate) boot: [u8; 16],
    pub(crate) installation: [u8; 16],
    pub(crate) supervisor_pid: u32,
    pub(crate) supervisor_start: u64,
    pub(crate) supervisor_image: (u64, u64),
    /// `pid`, `user`, `cgroup`, `mnt` as `(dev, ino)`.
    pub(crate) namespaces: [(u64, u64); 4],
}

impl PairFacts {
    /// Distinct nonzero roles and identities; the launch ID is never the invocation.
    pub(crate) fn coherent(&self) -> bool {
        let ids = [
            self.launch_id,
            self.invocation,
            self.boot,
            self.installation,
        ];
        ids.iter().all(|id| *id != [0; 16])
            && self.launch_id != self.invocation
            && self.owner.0 != 0
            && self.owner.1 != 0
            && (self.child.uid, self.child.gid) == self.owner
            && self.child.pid != 0
            && self.supervisor_pid != 0
            && self.child.pid != self.supervisor_pid
            && self.child_start != 0
            && self.supervisor_start != 0
    }
}

/// The supervisor's registered pair as the authority over its P2 lanes. Every check runs
/// under the caller's absolute cutoff; none may block past it.
pub(crate) trait PairAuthority: Send {
    fn facts(&self) -> PairFacts;
    /// Authenticates one accepted lane socket before any protocol byte: the live birth
    /// child as the owner (credentials and original pidfd), the manager answer for both
    /// original handles, and the pair's self-census. Returns the lane's original peer
    /// pidfd, which the lane retains.
    fn check_lane(&mut self, socket: BorrowedFd<'_>, until: Instant) -> Result<OwnedFd>;
    /// A retained lane pidfd still names the live birth child.
    fn check_pidfd(&mut self, pidfd: BorrowedFd<'_>) -> Result<()>;
    /// Fresh manager validity and the pair's self-census (publication, grant receipt and
    /// queueing, issuer return, P3).
    fn revalidate(&mut self, until: Instant) -> Result<()>;
    /// Kills, drains and reaps the actor subtree and invalidates the pair. Idempotent;
    /// a cleanup step that could not be proven is returned, never dropped.
    fn retire(&mut self) -> Result<()>;
    /// Phase 2 (`issuer-ready`, D2-2 C5): the retained registration channel, taken once (one
    /// reader per phase), with the registration transcript and generation it binds. Without
    /// a registered channel Phase 2 refuses.
    fn issuer_ready_channel(&mut self) -> Result<PhaseTwo> {
        anyhow::bail!("no registration channel for issuer-ready")
    }
    /// The join (PR D): a duplicate of the birth child's original spawn-time pidfd, never a
    /// pidfd reopened from its PID. Without a registered birth handle the join refuses.
    fn actor_pidfd(&mut self) -> Result<OwnedFd> {
        anyhow::bail!("no original actor pidfd")
    }
    /// P3 (PR D): the pair generation's live authorization, which serializes every service
    /// ledger effect with the generation's revocation. Without it no ledger is built.
    fn live_authorization(
        &mut self,
    ) -> Result<Arc<dyn crate::vm::linux_installed::LiveAuthorization>> {
        anyhow::bail!("no live generation authorization")
    }
}

/// One side's Phase 2 handoff from its registered pair or link (D2-2 C5).
pub(crate) struct PhaseTwo {
    pub(crate) channel: Box<dyn crate::service::launch::issuer_ready::Channel + Send>,
    /// Record 8's confirmation over both Phase 1 stages.
    pub(crate) transcript: [u8; 32],
    pub(crate) generation: u64,
}

/// Accepts one lane of the registered pair: `SO_PASSCRED` already armed (inherited from the
/// listener, which armed it before `listen`), then the full check, all before any protocol
/// byte and within `until`. The lane keeps its original peer pidfd.
///
/// # Errors
///
/// The deadline, or any refused check (the caller retires the session).
pub(crate) fn accept_lane(
    pair: &mut dyn PairAuthority,
    stream: UnixStream,
    until: Instant,
) -> Result<PeerStream> {
    ensure!(Instant::now() < until, "lane deadline");
    wire::require_armed(&stream).context("lane SO_PASSCRED")?;
    let peer = pair.check_lane(stream.as_fd(), until)?;
    ensure!(Instant::now() < until, "lane deadline");
    let mut stream = PeerStream::adopt(stream, pair.facts().child, peer)?;
    stream.set_until(Some(until));
    Ok(stream)
}

/// The actor's immutable registration identity, from authenticated records 5–9.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkFacts {
    /// The registered supervisor as root.
    pub(crate) supervisor: Sender,
    pub(crate) supervisor_start: u64,
    pub(crate) supervisor_image: (u64, u64),
    pub(crate) launch_id: [u8; 16],
    pub(crate) invocation: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) boot: [u8; 16],
    pub(crate) installation: [u8; 16],
    pub(crate) namespaces: [(u64, u64); 4],
    pub(crate) owner: (u32, u32),
    pub(crate) child_pid: u32,
    pub(crate) child_start: u64,
}

impl LinkFacts {
    pub(crate) fn coherent(&self) -> bool {
        let ids = [
            self.launch_id,
            self.invocation,
            self.boot,
            self.installation,
        ];
        ids.iter().all(|id| *id != [0; 16])
            && self.launch_id != self.invocation
            && (self.supervisor.uid, self.supervisor.gid) == (0, 0)
            && self.supervisor.pid != 0
            && self.child_pid != 0
            && self.child_pid != self.supervisor.pid
            && self.owner.0 != 0
            && self.generation != 0
            && self.supervisor_start != 0
            && self.child_start != 0
    }
}

/// The actor's registered link as the authority over its P2 lanes, channel and observer.
pub(crate) trait LinkAuthority: Send + Sync {
    fn facts(&self) -> LinkFacts;
    /// The connected peer of `socket` is the live registered supervisor task: its
    /// `SO_PEERCRED` and `SO_PEERPIDFD`. Returns that original peer pidfd.
    fn check_lane(&self, socket: BorrowedFd<'_>) -> Result<OwnedFd>;
    /// `pidfd` is live and names the registered supervisor task.
    fn check_pidfd(&self, pidfd: BorrowedFd<'_>) -> Result<()>;
    /// The live self-census: a bracketed task roster (IDs, groups, five masks,
    /// `NoNewPrivs`, inherited filter and placement of every task), the leaf pin, both
    /// monitors, the generation object and the registration channel. No bus I/O.
    fn census(&self) -> Result<()>;
    /// Fresh manager validity, then [`Self::census`], all before the absolute `until`:
    /// contention for the manager connection counts against the same cutoff.
    fn revalidate(&self, until: Instant) -> Result<()>;
    /// The generation's revocation state: the link's latch and, from C4, the shared
    /// generation object's published state.
    fn revocation(&self) -> Arc<dyn Revocation>;
    /// The actor's read-only description of the shared generation object (C4). Without it
    /// every use-time section refuses.
    fn generation(&self) -> Option<super::generation::GenerationReader> {
        None
    }
    /// The issuer view the registration's authority channel pinned from its first verified
    /// grant; every guest operation context (C4) is bound to it. `None` until pinned.
    fn issuer_view(&self) -> Option<IssuerView> {
        None
    }
    /// Pins `view` as the registration's issuer view: the first pin holds and any other view
    /// is `false`. A link that keeps no registration-wide view accepts.
    fn pin_issuer_view(&self, view: IssuerView) -> bool {
        let _ = view;
        true
    }
    /// Permanently invalidates the generation.
    fn invalidate(&self);
    /// Phase 2 (`issuer-ready`, D2-2 C5): the retained registration channel, taken once,
    /// with the registration transcript and generation. Without one Phase 2 refuses.
    fn issuer_ready_channel(&self) -> Result<PhaseTwo> {
        anyhow::bail!("no registration channel for issuer-ready")
    }
}

/// The full connect-time check of one actor socket, armed before `connect`: the live
/// registered supervisor (credentials and original pidfd) and fresh manager validity, before
/// any byte and within `until`. Returns the original peer pidfd, which the caller retains.
fn connect_check(link: &dyn LinkAuthority, stream: &UnixStream, until: Instant) -> Result<OwnedFd> {
    ensure!(Instant::now() < until, "lane deadline");
    wire::require_armed(stream).context("lane SO_PASSCRED before connect")?;
    let peer = link.check_lane(stream.as_fd())?;
    link.revalidate(until)?;
    link.check_pidfd(peer.as_fd())?;
    ensure!(Instant::now() < until, "lane deadline");
    Ok(peer)
}

/// Connects one actor preamble lane (request or control).
///
/// # Errors
///
/// The deadline or any refused check; the link is invalidated by its own failures.
pub(crate) fn connect_lane(
    link: &dyn LinkAuthority,
    stream: UnixStream,
    until: Instant,
) -> Result<PeerStream> {
    let peer = connect_check(link, &stream, until)?;
    let mut stream = PeerStream::adopt(stream, link.facts().supervisor, peer)?;
    stream.set_until(Some(until));
    Ok(stream)
}

/// Connects the dedicated authority socket with the same full check as a preamble lane,
/// the manager included. Its traffic is `installed.rs`'s; the original peer pidfd is
/// returned for the caller to retain for the channel's whole life.
///
/// # Errors
///
/// As [`connect_lane`].
pub(crate) fn connect_authority(
    link: &dyn LinkAuthority,
    stream: UnixStream,
    until: Instant,
) -> Result<(UnixStream, OwnedFd)> {
    let peer = connect_check(link, &stream, until)?;
    Ok((stream, peer))
}

/// The process's one registration identity. It holds the immutable registered link only,
/// never a per-operation or "latest" binding; operations carry their own context.
static LINK: OnceLock<Arc<dyn LinkAuthority>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_LINK: std::cell::RefCell<Option<Arc<dyn LinkAuthority>>> =
        const { std::cell::RefCell::new(None) };
}

/// Publishes this actor's registered link once. A second publication refuses.
///
/// # Errors
///
/// A link was already published or the facts are incoherent.
pub(crate) fn publish_link(link: Arc<dyn LinkAuthority>) -> Result<()> {
    ensure!(link.facts().coherent(), "registered link facts");
    LINK.set(link)
        .map_err(|_| anyhow::anyhow!("registered link already published"))
}

/// The published link. Tests see only their own thread's override.
pub(crate) fn registered_link() -> Option<Arc<dyn LinkAuthority>> {
    #[cfg(test)]
    {
        TEST_LINK.with(|link| link.borrow().clone())
    }
    #[cfg(not(test))]
    {
        LINK.get().cloned()
    }
}

/// Installs `link` as this test thread's registration until the guard drops.
#[cfg(test)]
pub(crate) fn install_test_link(link: Arc<dyn LinkAuthority>) -> TestLinkGuard {
    TEST_LINK.with(|slot| *slot.borrow_mut() = Some(link));
    TestLinkGuard(std::marker::PhantomData)
}

#[cfg(test)]
pub(crate) struct TestLinkGuard(std::marker::PhantomData<*const ()>);

#[cfg(test)]
impl Drop for TestLinkGuard {
    fn drop(&mut self) {
        TEST_LINK.with(|slot| *slot.borrow_mut() = None);
    }
}

/// A refusal the frozen hunks map to `Refusal::Binding`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Refused;

fn refused<E>(_: E) -> Refused {
    Refused
}

/// The validity source `installed.rs`'s `Channel` holds for its dedicated authority socket.
pub(crate) struct ChannelLink {
    link: Option<Arc<dyn LinkAuthority>>,
    sender: Sender,
    /// The original peer pidfds of the authority and request sockets, retained for the
    /// channel's whole life (registered channels only).
    peers: Option<[OwnedFd; 2]>,
    /// The issuer view the channel's first verified grant named; every later grant and
    /// every guest operation context must name the same one.
    view: OnceLock<IssuerView>,
    retire: OwnedFd,
    latch: Latch,
}

impl ChannelLink {
    /// Binds the authority socket: `SO_PASSCRED` armed before any traffic (before `connect`
    /// on a registered actor), the same live kernel peer on both sockets, and (with a
    /// published link) both sockets' original peer pidfds naming the registered supervisor,
    /// retained. Production refuses without a link.
    ///
    /// # Errors
    ///
    /// Any failed step.
    pub(crate) fn bind(authority: &UnixStream, request: &UnixStream) -> Result<Self, Refused> {
        let link = registered_link();
        if link.is_some() {
            wire::require_armed(authority).map_err(refused)?;
        } else {
            // Only `#[cfg(test)]` socketpairs reach here (production refuses below).
            wire::arm_credentials(authority).map_err(refused)?;
        }
        let sender = wire::peer_credentials(authority).map_err(refused)?;
        if wire::peer_credentials(request).map_err(refused)? != sender {
            return Err(Refused);
        }
        let peers = match &link {
            Some(link) => {
                if link.facts().supervisor != sender {
                    return Err(Refused);
                }
                let peers = [
                    link.check_lane(authority.as_fd()).map_err(refused)?,
                    link.check_lane(request.as_fd()).map_err(refused)?,
                ];
                link.census().map_err(refused)?;
                Some(peers)
            }
            #[cfg(test)]
            None => None,
            #[cfg(not(test))]
            None => return Err(Refused),
        };
        Ok(Self {
            link,
            sender,
            peers,
            view: OnceLock::new(),
            retire: authority.as_fd().try_clone_to_owned().map_err(refused)?,
            latch: Latch::default(),
        })
    }

    /// An operation's issuer view against the channel's pinned one: issuer-open's
    /// enrollment-only context (`None`) may pin it; a guest operation needs it pinned and
    /// equal.
    fn issuer_bound(&self, issuer: Option<IssuerView>) -> bool {
        match (issuer, self.view.get()) {
            (None, _) => true,
            (Some(want), Some(pinned)) => want == *pinned,
            (Some(_), None) => false,
        }
    }

    /// Latches and shuts the channel down; needs no mutex.
    fn retire_now(&self) {
        self.latch.trip();
        let _ = rustix::net::shutdown(&self.retire, rustix::net::Shutdown::Both);
    }

    /// Starts one exchange **before** the mutex wait: the original binding, verb, argument
    /// and one absolute cutoff. With an entered context the context's **shared** cutoff is
    /// shortened to `min(enclosing, entry + 2 s)`, so nested exchanges stay inside one
    /// operation budget. With a registered link the operation's entered context is required
    /// and the manager is re-queried here under that same cutoff, never under the
    /// authority mutex.
    ///
    /// # Errors
    ///
    /// A latched channel, a missing or mismatched context, a verb outside the binding, an
    /// expired cutoff or failed manager validity. Every refusal retires the channel.
    pub(crate) fn begin(&self, verb: u8, arg: [u8; 16]) -> Result<PendingExchange<'_>, Refused> {
        let entry = Instant::now();
        let context = OperationContext::current();
        let own = shortened(None, entry, EXCHANGE_LIMIT);
        let cutoff = context.as_ref().map_or(own, |context| context.shorten(own));
        let pending = PendingExchange {
            channel: self,
            cutoff,
            verb,
            context,
            open: true,
        };
        pending.admit(arg)?;
        Ok(pending)
    }
}

/// An exchange between capture and lock. Dropping it before [`Self::arm`] retires.
pub(crate) struct PendingExchange<'c> {
    channel: &'c ChannelLink,
    cutoff: Instant,
    verb: u8,
    context: Option<OperationContext>,
    open: bool,
}

impl<'c> PendingExchange<'c> {
    fn admit(&self, arg: [u8; 16]) -> Result<(), Refused> {
        if self.channel.latch.tripped() {
            return Err(Refused);
        }
        if let Some(context) = &self.context {
            context.check(Instant::now()).map_err(refused)?;
            if !context.permits(self.verb, arg) {
                return Err(Refused);
            }
        }
        if let Some(link) = &self.channel.link {
            let context = self.context.as_ref().ok_or(Refused)?;
            let facts = link.facts();
            let binding = context.binding();
            if (binding.registration, binding.generation) != (facts.launch_id, facts.generation)
                || !self.channel.issuer_bound(binding.issuer)
            {
                return Err(Refused);
            }
            link.revalidate(self.cutoff).map_err(refused)?;
            context.check(Instant::now()).map_err(refused)?;
        }
        (Instant::now() < self.cutoff).then_some(()).ok_or(Refused)
    }

    /// One bounded slice of the mutex wait. A holder that stalls past the cutoff refuses.
    ///
    /// # Errors
    ///
    /// The cutoff passed, or the channel or context was invalidated meanwhile.
    pub(crate) fn wait(&self) -> Result<(), Refused> {
        let now = Instant::now();
        if now >= self.cutoff || self.channel.latch.tripped() {
            return Err(Refused);
        }
        if let Some(context) = &self.context {
            context.check(now).map_err(refused)?;
        }
        std::thread::sleep(LOCK_SLICE.min(self.cutoff - now));
        Ok(())
    }

    /// Retires the channel (a poisoned mutex) and returns the refusal.
    pub(crate) fn retire(mut self) -> Refused {
        self.open = false;
        self.channel.retire_now();
        Refused
    }

    /// Under the mutex, before writing: the cutoff, latch, context, both original peers
    /// and the registered census. The returned guard is declared after the mutex guard, so
    /// a failure retires the channel **before** the mutex unlocks, also on unwind.
    ///
    /// # Errors
    ///
    /// Any failed check; the channel is retired.
    pub(crate) fn arm<'s>(
        mut self,
        socket: &'s UnixStream,
        request: &UnixStream,
    ) -> Result<ArmedExchange<'c, 's>, Refused> {
        self.open = false;
        let armed = ArmedExchange {
            channel: self.channel,
            fd: socket.as_fd(),
            cutoff: self.cutoff,
            verb: self.verb,
            context: self.context.take(),
            done: false,
        };
        armed.live(request)?;
        Ok(armed)
    }
}

impl Drop for PendingExchange<'_> {
    fn drop(&mut self) {
        if self.open {
            self.channel.retire_now();
        }
    }
}

/// An exchange under the authority mutex. Dropping it before [`Self::complete`] retires.
pub(crate) struct ArmedExchange<'c, 's> {
    channel: &'c ChannelLink,
    fd: BorrowedFd<'s>,
    cutoff: Instant,
    verb: u8,
    context: Option<OperationContext>,
    done: bool,
}

impl<'s> ArmedExchange<'_, 's> {
    fn live(&self, request: &UnixStream) -> Result<(), Refused> {
        let now = Instant::now();
        if now >= self.cutoff || self.channel.latch.tripped() {
            return Err(Refused);
        }
        if let Some(context) = &self.context {
            context.expect_current().map_err(refused)?;
            context.check(now).map_err(refused)?;
        }
        let sender = self.channel.sender;
        let peers = [self.fd, request.as_fd()];
        for peer in peers {
            if !socket_live(peer) || wire::peer_credentials(peer).map_err(refused)? != sender {
                return Err(Refused);
            }
        }
        if let Some(link) = &self.channel.link {
            let held = self.channel.peers.as_ref().ok_or(Refused)?;
            for (peer, held) in peers.into_iter().zip(held) {
                let fresh = link.check_lane(peer).map_err(refused)?;
                link.check_pidfd(held.as_fd()).map_err(refused)?;
                same_task(&fresh, held.as_fd()).map_err(refused)?;
            }
            link.census().map_err(refused)?;
        }
        // The original context and cutoff, again after the last observation.
        if let Some(context) = &self.context {
            context.expect_current().map_err(refused)?;
            context.check(Instant::now()).map_err(refused)?;
        }
        (Instant::now() < self.cutoff).then_some(()).ok_or(Refused)
    }

    /// Credential-checked spans from the original sender under the original cutoff.
    pub(crate) fn wire(&self) -> SpanIo<'s> {
        SpanIo::new(self.fd, self.channel.sender, Some(self.cutoff))
    }

    /// After the last byte and framing: both peers, monitors, revocation, cancellation, the
    /// cutoff, and the verb's payload, before any payload is returned.
    ///
    /// # Errors
    ///
    /// [`PayloadFault::Child`] for a malformed child binding, otherwise
    /// [`PayloadFault::Binding`]; the channel is retired.
    pub(crate) fn complete(
        mut self,
        request: &UnixStream,
        payload: &[u8; super::AUTH_PAYLOAD],
    ) -> Result<(), PayloadFault> {
        self.live(request).map_err(|_| PayloadFault::Binding)?;
        let invocations = self
            .channel
            .link
            .as_ref()
            .map(|link| (link.facts().invocation, link.facts().launch_id));
        if let Some(fault) = payload_fault(self.verb, payload, invocations) {
            return Err(fault);
        }
        if self.verb == VERB_GRANT {
            self.pin_view(grant_view(payload))
                .map_err(|_| PayloadFault::Binding)?;
        }
        self.live(request).map_err(|_| PayloadFault::Binding)?;
        self.done = true;
        Ok(())
    }

    /// A verified grant names the channel's pinned issuer view (the first one pins it) and
    /// the operation's own, when it carries one.
    fn pin_view(&self, view: IssuerView) -> Result<(), Refused> {
        let bound = self
            .context
            .as_ref()
            .and_then(|context| context.binding().issuer);
        if bound.is_some_and(|want| want != view) {
            return Err(Refused);
        }
        let pinned = self.channel.view.get_or_init(|| view);
        if *pinned != view {
            return Err(Refused);
        }
        // The registration keeps the same view for every guest operation it creates.
        match &self.channel.link {
            Some(link) if !link.pin_issuer_view(view) => Err(Refused),
            _ => Ok(()),
        }
    }
}

impl Drop for ArmedExchange<'_, '_> {
    fn drop(&mut self) {
        if !self.done {
            self.channel.retire_now();
        }
    }
}

/// The supervisor sample the frozen observer receives: `(pid, start ticks, uid, gid,
/// (image dev, image ino), namespace inodes)`.
pub(crate) type ServiceSample = (u32, u64, u32, u32, (u64, u64), [u64; 4]);

/// `scope.rs`'s protected evidence source over the published link.
pub(crate) struct ScopeSource(Arc<dyn LinkAuthority>);

impl ScopeSource {
    /// The published registration. Production has no other source.
    ///
    /// # Errors
    ///
    /// No link was published (no registered M1 launch).
    pub(crate) fn registered() -> Result<Self, Refused> {
        registered_link().map(Self).ok_or(Refused)
    }

    /// The enrolled record names exactly the registered pair: the supervisor as root at
    /// its start, this actor at its birth, the manager invocation and launch ID, and boot.
    ///
    /// # Errors
    ///
    /// Any difference.
    pub(crate) fn check_record(
        &self,
        pids: (u32, u32),
        starts: (u64, u64),
        service_ids: (u32, u32),
        invocations: ([u8; 16], [u8; 16]),
        boot: [u8; 16],
    ) -> Result<(), Refused> {
        let f = self.0.facts();
        let ok = f.coherent()
            && pids == (f.supervisor.pid, f.child_pid)
            && starts == (f.supervisor_start, f.child_start)
            && service_ids == (f.supervisor.uid, f.supervisor.gid)
            && invocations == (f.invocation, f.launch_id)
            && boot == f.boot;
        ok.then_some(()).ok_or(Refused)
    }

    /// The request socket's original peer pidfd (`SO_PEERPIDFD`), checked against the
    /// registration. It is never reopened from a PID.
    ///
    /// # Errors
    ///
    /// The peer is not the live registered supervisor.
    pub(crate) fn service_pidfd(&self, request: &UnixStream) -> Result<OwnedFd, Refused> {
        self.0.check_lane(request.as_fd()).map_err(refused)
    }

    /// The service sample from authenticated registration evidence after checking the
    /// retained pidfd, the census and that the live grant names `(invocation, launch ID)`.
    ///
    /// # Errors
    ///
    /// Any mismatch.
    pub(crate) fn service(
        &self,
        pidfd: BorrowedFd<'_>,
        (pid, ids, start): (u32, (u32, u32), u64),
        invocations: ([u8; 16], [u8; 16]),
    ) -> Result<ServiceSample, Refused> {
        self.0.check_pidfd(pidfd).map_err(refused)?;
        self.0.census().map_err(refused)?;
        let f = self.0.facts();
        let ok = (pid, start) == (f.supervisor.pid, f.supervisor_start)
            && ids == (f.supervisor.uid, f.supervisor.gid)
            && invocations == (f.invocation, f.launch_id);
        if !ok {
            return Err(Refused);
        }
        let ns = f.namespaces.map(|(_, ino)| ino);
        self.0.check_pidfd(pidfd).map_err(refused)?;
        Ok((pid, start, ids.0, ids.1, f.supervisor_image, ns))
    }
}

/// The scope-return hook of `observe_live_scope`: the context entered at its start must
/// still be the current one and valid when it returns; a registered source also needs a
/// context bound to the registration, generation and the observed issuer view, and a fresh
/// census, after which the original context is checked once more.
pub(crate) struct ScopeHook(Option<OperationContext>);

impl ScopeHook {
    pub(crate) fn capture() -> Self {
        Self(OperationContext::current())
    }

    /// `view` is the issuer view the returning scope observed (its grant's enrollment and
    /// issuer epoch).
    ///
    /// # Errors
    ///
    /// A missing, replaced or invalid context, another issuer view, or a failed census.
    pub(crate) fn at_return(
        &self,
        source: Option<&ScopeSource>,
        view: IssuerView,
    ) -> Result<(), Refused> {
        if let Some(source) = source {
            let context = self.0.as_ref().ok_or(Refused)?;
            let facts = source.0.facts();
            let binding = context.binding();
            if (binding.registration, binding.generation) != (facts.launch_id, facts.generation)
                || binding.issuer.is_some_and(|want| want != view)
            {
                return Err(Refused);
            }
            source.0.census().map_err(refused)?;
        }
        // The original context and cutoff, after the final census.
        if let Some(context) = &self.0 {
            context.expect_current().map_err(refused)?;
            context.check(Instant::now()).map_err(refused)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "registered_tests.rs"]
mod tests;
