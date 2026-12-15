//! The registered M1 pair (supervisor side) and link (actor side) as P2 lane authorities,
//! and the two hooks the approved frozen hunks call (ADR 0101 (c) and A, D2-2 C3).
//! **Unverified on real hardware.**
//!
//! - [`PairAuthority`] / [`accept_lane`]: the supervisor authenticates every accepted lane
//!   (request, authority, control) **before any protocol byte**: `SO_PASSCRED` armed, the
//!   peer's `SO_PEERCRED` and `SO_PEERPIDFD` are the registered birth child as the owner, the
//!   manager confirms both original handles, and the pair's live self-census holds.
//! - [`LinkAuthority`] / [`connect_lane`]: the actor's mirror on each connect.
//! - [`ChannelLink`]: `installed.rs`'s `Channel` validity. It arms `SO_PASSCRED` on the
//!   dedicated authority socket at connect, binds the registration generation, and gives each
//!   `exchange` one absolute cutoff captured before the mutex wait, credential-checked spans,
//!   and checks before writing and after the last byte. A failed or abandoned exchange
//!   retires the channel (latch and shutdown) before its mutex unlocks.
//! - [`ScopeSource`] / [`ScopeHook`]: `scope.rs`'s protected evidence source. The service
//!   sample comes from authenticated registration evidence and the retained original peer
//!   pidfd, never from cross-UID procfs.
//!
//! Production has no unregistered fallback: without a published link both hooks refuse.
//! Only `#[cfg(test)]` builds accept a socket-only channel so the frozen socketpair tests
//! keep exercising credentials, framing and deadlines.
#![forbid(unsafe_code)]

use super::{
    EXCHANGE_LIMIT, Latch, OperationContext, PayloadFault, Revocation, Sender, payload_fault,
    shortened,
    wire::{self, PeerStream, SpanIo},
};
use anyhow::{Context, Result, ensure};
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

/// The remaining budget before `until`, capped by [`MANAGER_BUDGET`].
pub(crate) fn budget(until: Instant) -> Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    ensure!(!left.is_zero(), "lane deadline");
    Ok(left.min(MANAGER_BUDGET))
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

/// The supervisor's registered pair as the authority over its P2 lanes.
pub(crate) trait PairAuthority {
    fn facts(&self) -> PairFacts;
    /// Authenticates one accepted lane socket before any protocol byte: the live birth
    /// child as the owner (credentials and original pidfd), the manager answer for both
    /// original handles, and the pair's self-census.
    fn check_lane(&mut self, socket: BorrowedFd<'_>, budget: Duration) -> Result<()>;
    /// Fresh manager validity and the pair's self-census (publication, issuer return, P3).
    fn revalidate(&mut self, budget: Duration) -> Result<()>;
    /// Kills, drains and reaps the actor subtree and invalidates the pair. Idempotent.
    fn retire(&mut self) -> Result<()>;
}

/// Accepts one lane of the registered pair: `SO_PASSCRED` first, then the full check, all
/// before any protocol byte and within `until`.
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
    wire::arm_credentials(&stream).context("lane SO_PASSCRED")?;
    pair.check_lane(stream.as_fd(), budget(until)?)?;
    ensure!(Instant::now() < until, "lane deadline");
    let mut stream = PeerStream::arm(stream, pair.facts().child)?;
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
    /// The live self-census: threads, IDs and profile, placement and leaf pin, both
    /// monitors, the generation object and the registration channel. No bus I/O.
    fn census(&self) -> Result<()>;
    /// Fresh manager validity under `budget`, then [`Self::census`].
    fn revalidate(&self, budget: Duration) -> Result<()>;
    /// The generation's revocation state (C3: the link's own latch).
    fn revocation(&self) -> Arc<dyn Revocation>;
    /// Permanently invalidates the generation.
    fn invalidate(&self);
}

/// Connects one actor lane: `SO_PASSCRED` first, then the full check, before any byte.
///
/// # Errors
///
/// The deadline or any refused check; the link is invalidated by its own failures.
pub(crate) fn connect_lane(
    link: &dyn LinkAuthority,
    stream: UnixStream,
    until: Instant,
) -> Result<PeerStream> {
    ensure!(Instant::now() < until, "lane deadline");
    wire::arm_credentials(&stream).context("lane SO_PASSCRED")?;
    drop(link.check_lane(stream.as_fd())?);
    link.revalidate(budget(until)?)?;
    ensure!(Instant::now() < until, "lane deadline");
    let mut stream = PeerStream::arm(stream, link.facts().supervisor)?;
    stream.set_until(Some(until));
    Ok(stream)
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
    retire: OwnedFd,
    latch: Latch,
}

impl ChannelLink {
    /// Binds the authority socket: `SO_PASSCRED` before application traffic, the same live
    /// kernel peer on both sockets, and (with a published link) both sockets' original peer
    /// pidfds naming the registered supervisor. Production refuses without a link.
    ///
    /// # Errors
    ///
    /// Any failed step.
    pub(crate) fn bind(authority: &UnixStream, request: &UnixStream) -> Result<Self, Refused> {
        wire::arm_credentials(authority).map_err(refused)?;
        let sender = wire::peer_credentials(authority).map_err(refused)?;
        if wire::peer_credentials(request).map_err(refused)? != sender {
            return Err(Refused);
        }
        let link = registered_link();
        match &link {
            Some(link) => {
                if link.facts().supervisor != sender {
                    return Err(Refused);
                }
                drop(link.check_lane(authority.as_fd()).map_err(refused)?);
                drop(link.check_lane(request.as_fd()).map_err(refused)?);
                link.census().map_err(refused)?;
            }
            #[cfg(test)]
            None => {}
            #[cfg(not(test))]
            None => return Err(Refused),
        }
        Ok(Self {
            link,
            sender,
            retire: authority.as_fd().try_clone_to_owned().map_err(refused)?,
            latch: Latch::default(),
        })
    }

    /// Latches and shuts the channel down; needs no mutex.
    fn retire_now(&self) {
        self.latch.trip();
        let _ = rustix::net::shutdown(&self.retire, rustix::net::Shutdown::Both);
    }

    /// Starts one exchange **before** the mutex wait: the original binding, verb, argument
    /// and one absolute cutoff `min(enclosing, entry + 2 s)`. With a registered link the
    /// operation's entered context is required and the manager is re-queried here, never
    /// under the authority mutex.
    ///
    /// # Errors
    ///
    /// A latched channel, a missing or mismatched context, a verb outside the binding, an
    /// expired cutoff or failed manager validity. Every refusal retires the channel.
    pub(crate) fn begin(&self, verb: u8, arg: [u8; 16]) -> Result<PendingExchange<'_>, Refused> {
        let entry = Instant::now();
        let context = OperationContext::current();
        let cutoff = shortened(
            context.as_ref().map(OperationContext::cutoff),
            entry,
            EXCHANGE_LIMIT,
        );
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
            if (binding.registration, binding.generation) != (facts.launch_id, facts.generation) {
                return Err(Refused);
            }
            let left = self.cutoff.saturating_duration_since(Instant::now());
            link.revalidate(left.min(MANAGER_BUDGET)).map_err(refused)?;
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
            for peer in peers {
                drop(link.check_lane(peer).map_err(refused)?);
            }
            link.census().map_err(refused)?;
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
        self.live(request).map_err(|_| PayloadFault::Binding)?;
        self.done = true;
        Ok(())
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
/// context and a fresh census.
pub(crate) struct ScopeHook(Option<OperationContext>);

impl ScopeHook {
    pub(crate) fn capture() -> Self {
        Self(OperationContext::current())
    }

    /// # Errors
    ///
    /// A missing, replaced or invalid context, or a failed census.
    pub(crate) fn at_return(&self, source: Option<&ScopeSource>) -> Result<(), Refused> {
        if let Some(context) = &self.0 {
            context.expect_current().map_err(refused)?;
            context.check(Instant::now()).map_err(refused)?;
        }
        if let Some(source) = source {
            let context = self.0.as_ref().ok_or(Refused)?;
            let facts = source.0.facts();
            let binding = context.binding();
            if (binding.registration, binding.generation) != (facts.launch_id, facts.generation) {
                return Err(Refused);
            }
            source.0.census().map_err(refused)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "registered_tests.rs"]
mod tests;
