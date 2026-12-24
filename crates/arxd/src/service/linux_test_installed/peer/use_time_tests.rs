//! A through use with a fixture link over a real generation cell and real `flock`s: the
//! child row's guard, the effect section, and authority replies queued or fragmented across
//! a revocation or the cutoff. [`TestLink`] is shared with the admission gate tests.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::peer::{
    AUTH_PAYLOAD, AUTH_REPLY, AUTH_REQUEST, IssuerView, Latch, Revocation, Sender, VERB_CHILD,
    VERB_GRANT, auth_reply,
    generation::{GenerationReader, GenerationWriter, Revoked, link_revocation},
    registered::{ChannelLink, LinkFacts, install_test_link},
    wire,
};
use anyhow::{Result, ensure};
use rustix::process::{PidfdFlags, getgid, getpid, getuid, pidfd_open};
use std::{
    io::{Read, Write},
    os::{
        fd::{BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{
        Mutex,
        atomic::{AtomicIsize, AtomicU64, Ordering},
    },
    thread,
};

pub(crate) const LAUNCH: [u8; 16] = [0x4c; 16];
const INVOCATION: [u8; 16] = [0x49; 16];
const GENERATION: u64 = 0x0bad_cafe_f00d_0001;
/// The registration's pinned issuer view: the enrollment and issuer epoch [`grant`] names.
pub(crate) const VIEW: IssuerView = ([0x10; 16], [0x11; 16]);

fn me() -> Sender {
    Sender {
        pid: std::process::id(),
        uid: getuid().as_raw(),
        gid: getgid().as_raw(),
    }
}

/// A census interleaving: told whether the census runs inside an entered operation context,
/// `true` once it is done.
type CensusHook = Box<dyn FnMut(bool) -> bool + Send>;

/// A registered link over a real sealed generation cell: the census can be refused outright
/// or after a number of passes, and the supervisor side can revoke.
pub(crate) struct TestLink {
    writer: GenerationWriter,
    reader: GenerationReader,
    latch: Latch,
    /// Census passes left before it refuses; negative is unlimited.
    passes: AtomicIsize,
    /// How long each census takes, in milliseconds.
    stall: AtomicU64,
    /// Runs at the start of every census, told whether it runs inside an entered operation
    /// context, until it returns `true` (a test's interleaving point).
    hook: Mutex<Option<CensusHook>>,
    /// Whether each census ran inside an entered operation context.
    entered: Mutex<Vec<bool>>,
}

impl TestLink {
    pub(crate) fn new() -> Arc<Self> {
        let (writer, fd) = GenerationWriter::create(GENERATION).unwrap();
        let reader = GenerationReader::adopt(fd, writer.identity().unwrap(), GENERATION).unwrap();
        Arc::new(Self {
            writer,
            reader,
            latch: Latch::default(),
            passes: AtomicIsize::new(-1),
            stall: AtomicU64::new(0),
            hook: Mutex::new(None),
            entered: Mutex::new(Vec::new()),
        })
    }

    /// Each census takes `ms` milliseconds from now on.
    pub(crate) fn census_stall(&self, ms: u64) {
        self.stall.store(ms, Ordering::SeqCst);
    }

    /// Runs `hook` at the start of each census, with whether that census runs inside an
    /// entered operation context, until it returns `true`.
    pub(crate) fn at_census(&self, hook: impl FnMut(bool) -> bool + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Whether each census so far ran inside an entered operation context, in order.
    pub(crate) fn census_trace(&self) -> Vec<bool> {
        self.entered.lock().unwrap().clone()
    }

    /// The supervisor revokes the generation (no holder may remain).
    pub(crate) fn revoke(&self) -> Revoked {
        self.writer
            .revoke(Duration::from_secs(2), &mut || panic!("no fence expected"))
    }

    /// The census passes `n` more times, then refuses.
    pub(crate) fn census_passes(&self, n: isize) {
        self.passes.store(n, Ordering::SeqCst);
    }

    /// A guest operation of this registration for `attempt`.
    pub(crate) fn operation(&self, attempt: [u8; 16], cutoff: Instant) -> OperationContext {
        operation_for(self, [0x52; 16], attempt, cutoff)
    }
}

impl LinkAuthority for TestLink {
    fn facts(&self) -> LinkFacts {
        LinkFacts {
            supervisor: me(),
            supervisor_start: 9,
            supervisor_image: (1, 2),
            launch_id: LAUNCH,
            invocation: INVOCATION,
            generation: GENERATION,
            boot: [3; 16],
            installation: [4; 16],
            namespaces: [(5, 6); 4],
            owner: (1000, 1001),
            child_pid: me().pid + 1,
            child_start: 11,
        }
    }

    fn check_lane(&self, socket: BorrowedFd<'_>) -> Result<OwnedFd> {
        ensure!(wire::peer_credentials(socket)? == me(), "fixture peer");
        Ok(pidfd_open(getpid(), PidfdFlags::empty())?)
    }

    fn check_pidfd(&self, _: BorrowedFd<'_>) -> Result<()> {
        Ok(())
    }

    fn census(&self) -> Result<()> {
        let entered = OperationContext::current().is_some();
        self.entered.lock().unwrap().push(entered);
        let hook = self.hook.lock().unwrap().take();
        if let Some(mut hook) = hook
            && !hook(entered)
        {
            *self.hook.lock().unwrap() = Some(hook);
        }
        thread::sleep(Duration::from_millis(self.stall.load(Ordering::SeqCst)));
        // Positive: one more pass is spent; zero: refused; negative: unlimited.
        let pass = self
            .passes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n > 0).then(|| n - 1)
            })
            .map_or_else(|n| n < 0, |_| true);
        ensure!(pass && !self.latch.tripped(), "fixture census");
        ensure!(self.reader.live(), "fixture generation");
        Ok(())
    }

    fn revalidate(&self, _: Instant) -> Result<()> {
        self.census()
    }

    fn revocation(&self) -> Arc<dyn Revocation> {
        link_revocation(self.latch.clone(), self.reader.clone())
    }

    fn generation(&self) -> Option<GenerationReader> {
        Some(self.reader.clone())
    }

    fn issuer_view(&self) -> Option<IssuerView> {
        Some(VIEW)
    }

    fn pin_issuer_view(&self, view: IssuerView) -> bool {
        view == VIEW
    }

    fn invalidate(&self) {
        self.latch.trip();
    }
}

const ATTEMPT: [u8; 16] = [0x41; 16];
const ISSUER: usize = 0x1000;

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn without_a_registered_link_only_tests_admit_an_unbound_child_use() {
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    guard.complete(ISSUER).unwrap();
    assert!(ChildUse::begin(0, ATTEMPT).is_err(), "no issuer address");
    let section = effect_section(None).unwrap();
    drop(section);
}

#[test]
fn a_registered_child_use_needs_the_entered_operation_of_this_attempt() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    assert!(ChildUse::begin(ISSUER, ATTEMPT).is_err(), "no context");

    let op = link.operation(ATTEMPT, soon());
    let entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    guard.complete(ISSUER).unwrap();
    assert!(op.check(Instant::now()).is_ok(), "a completed use keeps it");

    // Another attempt or another issuer refuses and cancels the operation.
    assert!(ChildUse::begin(ISSUER, [0x42; 16]).is_err());
    assert!(op.check(Instant::now()).is_err());
    drop(entered);

    let op = link.operation(ATTEMPT, soon());
    let _entered = op.enter().unwrap();
    ChildUse::begin(ISSUER, ATTEMPT)
        .unwrap()
        .complete(ISSUER)
        .unwrap();
    assert!(ChildUse::begin(ISSUER + 8, ATTEMPT).is_err(), "one issuer");
}

#[test]
fn an_enrollment_only_or_foreign_generation_context_never_authorizes_a_child() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let enrollment =
        OperationContext::enrollment_only(LAUNCH, GENERATION, soon(), link.revocation());
    let entered = enrollment.enter().unwrap();
    assert!(ChildUse::begin(ISSUER, [0; 16]).is_err());
    assert!(effect_section(Some(&enrollment)).is_err());
    drop(entered);
    let foreign = OperationContext::new(
        OperationBinding {
            registration: LAUNCH,
            generation: GENERATION + 1,
            request: [1; 16],
            attempt: ATTEMPT,
            purpose: Purpose::Operation,
            issuer: Some(VIEW),
        },
        soon(),
        link.revocation(),
    );
    let _entered = foreign.enter().unwrap();
    assert!(ChildUse::begin(ISSUER, ATTEMPT).is_err());
    assert!(effect_section(Some(&foreign)).is_err());
}

#[test]
fn validity_lost_between_bind_and_return_rejects_the_completed_proof() {
    {
        let link = TestLink::new();
        let _registered = install_test_link(link.clone());
        let op = link.operation(ATTEMPT, soon());
        let _entered = op.enter().unwrap();
        // Census fails after the bind, as if lost during the child observation.
        link.census_passes(1);
        let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
        assert!(guard.complete(ISSUER).is_err());
        assert!(
            op.check(Instant::now()).is_err(),
            "the operation is retired"
        );
    }

    // A revocation between bind and return also rejects it.
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let op = link.operation(ATTEMPT, soon());
    let _entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    assert_eq!(link.revoke(), Revoked::Acknowledged);
    assert!(guard.complete(ISSUER).is_err());
    assert!(
        op.check(Instant::now()).is_err(),
        "the operation is retired"
    );
}

#[test]
fn a_replaced_or_exited_context_rejects_the_return() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let op = link.operation(ATTEMPT, soon());
    let entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    drop(entered);
    assert!(guard.complete(ISSUER).is_err(), "no longer entered");
}

#[test]
fn the_registry_wait_is_bounded_by_the_original_cutoff() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let cutoff = Instant::now() + Duration::from_millis(100);
    let op = link.operation(ATTEMPT, cutoff);
    let entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    let registry = Arc::new(Mutex::new(()));
    let holder = registry.lock().unwrap();
    let started = Instant::now();
    assert!(guard.lock(&registry).is_err());
    assert!(Instant::now() >= cutoff && started.elapsed() < Duration::from_secs(2));
    drop(holder);
    // A poisoned registry refuses immediately.
    let poisoned = Arc::new(Mutex::new(()));
    let p = Arc::clone(&poisoned);
    let _ = thread::spawn(move || {
        let _g = p.lock().unwrap();
        panic!("poison");
    })
    .join();
    let op = link.operation(ATTEMPT, soon());
    drop(entered);
    let _entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    assert!(guard.lock(&poisoned).is_err());
}

#[test]
fn a_shorter_first_use_bounds_every_later_use_wait_and_lock() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let op = link.operation(ATTEMPT, soon());
    let _entered = op.enter().unwrap();
    // The first use folds its own 2 s limit into the shared operation.
    let entry = Instant::now();
    let first = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    let shared = op.cutoff();
    assert!(shared <= entry + EXCHANGE_LIMIT + Duration::from_millis(50) && shared < soon());
    first.complete(ISSUER).unwrap();
    // A later, longer one never extends it.
    thread::sleep(Duration::from_millis(30));
    let later = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    assert_eq!(op.cutoff(), shared);
    // A nested exchange then shortens the shared operation; the later use's registry wait
    // ends there, not at its own entry + 2 s.
    let nested = Instant::now() + Duration::from_millis(80);
    op.shorten(nested);
    let registry = Mutex::new(());
    let holder = registry.lock().unwrap();
    let started = Instant::now();
    assert!(later.lock(&registry).is_err());
    assert!(Instant::now() >= nested && started.elapsed() < Duration::from_secs(1));
    drop(holder);
    // Past the cutoff even an uncontended lock refuses: the acquired lock is checked too.
    assert!(later.lock(&registry).is_err());
    assert!(registry.try_lock().is_ok(), "the refused lock was released");
}

#[test]
fn expiry_during_the_final_census_refuses_the_completed_use_and_the_section() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let op = link.operation(ATTEMPT, Instant::now() + Duration::from_millis(150));
    let entered = op.enter().unwrap();
    let guard = ChildUse::begin(ISSUER, ATTEMPT).unwrap();
    // The final census starts in time but ends after the cutoff.
    link.census_stall(300);
    assert!(guard.complete(ISSUER).is_err());
    drop(entered);
    link.census_stall(0);
    let section_op = link.operation(ATTEMPT, Instant::now() + Duration::from_millis(150));
    link.census_stall(300);
    assert!(effect_section(Some(&section_op)).is_err());
    link.census_stall(0);
    // Untouched, the same steps pass.
    let fine = link.operation(ATTEMPT, soon());
    let _entered = fine.enter().unwrap();
    ChildUse::begin(ISSUER, ATTEMPT)
        .unwrap()
        .complete(ISSUER)
        .unwrap();
    assert!(effect_section(Some(&fine)).is_ok());
}

#[test]
fn an_effect_section_is_single_last_and_closed_by_revocation() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    assert!(
        effect_section(None).is_err(),
        "a registered effect needs its operation"
    );
    let op = link.operation(ATTEMPT, soon());
    let section = effect_section(Some(&op)).unwrap();
    assert!(
        effect_section(Some(&op)).is_err(),
        "one local holder at a time"
    );
    drop(section);
    // Cancellation and the cutoff refuse under the lock.
    let cancelled = link.operation(ATTEMPT, soon());
    cancelled.cancel();
    assert!(effect_section(Some(&cancelled)).is_err());
    let expired = link.operation(ATTEMPT, Instant::now());
    assert!(effect_section(Some(&expired)).is_err());
    // A failed census under the lock refuses and releases it.
    link.census_passes(0);
    assert!(effect_section(Some(&op)).is_err());
    link.census_passes(-1);
    let section = effect_section(Some(&op)).unwrap();
    // A held section delays the acknowledgement; after it, nothing is admitted.
    let revoking = {
        let link = Arc::clone(&link);
        thread::spawn(move || link.revoke())
    };
    thread::sleep(Duration::from_millis(30));
    assert!(
        !revoking.is_finished(),
        "acknowledged while a section was held"
    );
    drop(section);
    assert_eq!(revoking.join().unwrap(), Revoked::Acknowledged);
    assert!(effect_section(Some(&op)).is_err());
    assert!(
        op.check(Instant::now()).is_err(),
        "revocation reaches the context"
    );
}

/// The actor's request and authority sockets and the service's authority end.
fn sockets() -> ((UnixStream, UnixStream), UnixStream, UnixStream) {
    let request = UnixStream::pair().unwrap();
    let (authority, service) = UnixStream::pair().unwrap();
    // The actor arms its authority socket before any traffic (before `connect` live).
    wire::arm_credentials(&authority).unwrap();
    (request, authority, service)
}

fn grant() -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    for (i, chunk) in p[..112].chunks_mut(16).enumerate() {
        chunk.fill(0x10 + u8::try_from(i).unwrap());
    }
    p[48..64].copy_from_slice(&INVOCATION);
    p[64..80].copy_from_slice(&LAUNCH);
    p[112..120].copy_from_slice(&5_u64.to_le_bytes());
    p[120..].fill(0x77);
    p
}

/// A complete child binding, as the installed producer would answer verb 2. Protocol
/// evidence only: no child, KVM file or proof stands behind it.
fn child_reply() -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    p[..16].fill(0x21);
    p[16..20].copy_from_slice(&12_u32.to_le_bytes());
    p[20..28].copy_from_slice(&7_u64.to_le_bytes());
    p[28..60].fill(0x66);
    p
}

/// Both ends stay live through the entire exchange, including the final refusal.
pub(crate) struct Channel {
    link: ChannelLink,
    request: (UnixStream, UnixStream),
    authority: UnixStream,
    service: UnixStream,
}

impl Channel {
    pub(crate) fn read_grant(&self) {
        assert!(self.exchange(Cut::None).unwrap());
    }

    pub(crate) fn opened(link: &TestLink) -> Self {
        let (request, authority, service) = sockets();
        let channel = Self {
            link: ChannelLink::bind(&authority, &request.0).unwrap(),
            request,
            authority,
            service,
        };
        let enrollment =
            OperationContext::enrollment_only(LAUNCH, GENERATION, soon(), link.revocation());
        let _entered = enrollment.enter().unwrap();
        assert!(channel.exchange(Cut::None).unwrap(), "enrollment pins VIEW");
        channel
    }

    /// Single small records fit in the socketpair. Run the responder synchronously so
    /// setup, queuing and the exact cut must succeed before any negative assertion.
    fn exchange(&self, cut: Cut<'_>) -> std::io::Result<bool> {
        self.exchange_for(VERB_GRANT, cut)
    }

    fn exchange_for(&self, verb: u8, cut: Cut<'_>) -> std::io::Result<bool> {
        let (arg, answer) = match verb {
            VERB_CHILD => (ATTEMPT, child_reply()),
            _ => ([0; 16], grant()),
        };
        let pending = self.link.begin(verb, arg).expect("entered issuer view");
        let armed = pending.arm(&self.authority, &self.request.0).unwrap();
        let mut wire = armed.wire();
        let mut request = [0; AUTH_REQUEST];
        request[0] = verb;
        request[1..17].fill(0x3c);
        request[17..].copy_from_slice(&arg);
        wire.write_all(&request).unwrap();

        let mut service = &self.service;
        let mut asked = [0; AUTH_REQUEST];
        service.read_exact(&mut asked).unwrap();
        assert_eq!(asked, request);
        let challenge = asked[1..17].try_into().unwrap();
        let reply = auth_reply(verb, challenge, &answer);
        let mut received = [0; AUTH_REPLY];
        let first = if matches!(cut, Cut::Fragmented(_) | Cut::Split { .. }) {
            40
        } else {
            AUTH_REPLY
        };
        service
            .write_all(&reply[..first])
            .expect("responder queued reply");
        match cut {
            Cut::None | Cut::Received(_) => {}
            Cut::Revoke(link) => {
                assert_eq!(link.revoke(), Revoked::Acknowledged);
            }
            Cut::Split { foreign } => {
                wire.read_exact(&mut received[..first]).unwrap();
                if foreign {
                    write_as_another_process(service, &reply[first..]);
                } else {
                    service.write_all(&reply[first..]).unwrap();
                }
            }
            Cut::Queued(cutoff) | Cut::Fragmented(cutoff) => {
                if first < AUTH_REPLY {
                    wire.read_exact(&mut received[..first]).unwrap();
                    assert_eq!(received[..first], reply[..first]);
                }
                let remaining = cutoff.saturating_duration_since(Instant::now());
                assert!(!remaining.is_zero(), "queued before the cutoff");
                thread::sleep(remaining);
                assert!(Instant::now() >= cutoff);
                if first < AUTH_REPLY {
                    service
                        .write_all(&reply[first..])
                        .expect("late fragment queued");
                }
            }
        }
        let offset = if first < AUTH_REPLY { first } else { 0 };
        wire.read_exact(&mut received[offset..])?;
        assert_eq!(received, reply);
        if let Cut::Received(link) = cut {
            assert_eq!(link.revoke(), Revoked::Acknowledged);
        }
        let payload = received[25..].try_into().unwrap();
        Ok(armed.complete(&self.request.0, &payload).is_ok())
    }
}

#[derive(Clone, Copy)]
enum Cut<'a> {
    None,
    Revoke(&'a TestLink),
    /// Revoked after the whole reply was received and before it is returned.
    Received(&'a TestLink),
    Queued(Instant),
    Fragmented(Instant),
    /// The rest of the reply is written on the same socket by this process, or by another.
    Split {
        foreign: bool,
    },
}

/// Another process of the same user writes `bytes` on this very socket.
pub(crate) fn write_as_another_process(socket: &UnixStream, bytes: &[u8]) {
    let mut child = std::process::Command::new("cat")
        .stdin(std::process::Stdio::piped())
        .stdout(std::os::fd::OwnedFd::from(socket.try_clone().unwrap()))
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn a_reply_queued_across_a_revocation_is_refused_with_both_peers_live() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let channel = Channel::opened(&link);
    let op = link.operation(ATTEMPT, soon());
    let _entered = op.enter().unwrap();
    assert!(channel.exchange(Cut::None).unwrap());
    assert!(!channel.exchange(Cut::Revoke(&link)).unwrap());
}

#[test]
fn a_reply_queued_or_fragmented_past_the_cutoff_is_refused() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    for cut in [Cut::Queued, Cut::Fragmented] {
        let channel = Channel::opened(&link);
        let cutoff = Instant::now() + Duration::from_millis(300);
        let op = link.operation(ATTEMPT, cutoff);
        let _entered = op.enter().unwrap();
        let error = channel.exchange(cut(cutoff)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}

/// The refused exchange retired its channel, so its reply can bind no child, and neither
/// can a later request of the same operation.
fn no_child_bound(channel: &Channel) {
    assert!(channel.link.begin(VERB_CHILD, ATTEMPT).is_err());
}

#[test]
fn a_child_reply_received_across_a_revocation_is_refused_with_both_peers_live() {
    type Revoking = for<'a> fn(&'a TestLink) -> Cut<'a>;
    let queued: Revoking = |link| Cut::Revoke(link);
    let received: Revoking = |link| Cut::Received(link);
    for cut in [queued, received] {
        let link = TestLink::new();
        let _registered = install_test_link(link.clone());
        let channel = Channel::opened(&link);
        let op = link.operation(ATTEMPT, soon());
        let _entered = op.enter().unwrap();
        // The same reply on the same channel binds while the generation is live.
        assert!(channel.exchange_for(VERB_CHILD, Cut::None).unwrap());
        assert!(!channel.exchange_for(VERB_CHILD, cut(&link)).unwrap());
        no_child_bound(&channel);
    }
}

#[test]
fn a_child_reply_queued_or_fragmented_past_the_cutoff_is_refused() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    for cut in [Cut::Queued, Cut::Fragmented] {
        let channel = Channel::opened(&link);
        let cutoff = Instant::now() + Duration::from_millis(300);
        let op = link.operation(ATTEMPT, cutoff);
        let _entered = op.enter().unwrap();
        assert!(channel.exchange_for(VERB_CHILD, Cut::None).unwrap());
        let error = channel.exchange_for(VERB_CHILD, cut(cutoff)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        no_child_bound(&channel);
    }
}

#[test]
fn a_reply_finished_by_another_process_is_refused_with_both_peers_live() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    for verb in [VERB_GRANT, VERB_CHILD] {
        let channel = Channel::opened(&link);
        let op = link.operation(ATTEMPT, soon());
        let _entered = op.enter().unwrap();
        let split = |foreign| channel.exchange_for(verb, Cut::Split { foreign });
        assert!(split(false).unwrap(), "the same bytes from the original");
        let error = split(true).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        no_child_bound(&channel);
    }
}

#[test]
fn a_child_request_waiting_for_the_channel_mutex_ends_at_the_cutoff() {
    let link = TestLink::new();
    let _registered = install_test_link(link.clone());
    let channel = Channel::opened(&link);
    let cutoff = Instant::now() + Duration::from_millis(300);
    let op = link.operation(ATTEMPT, cutoff);
    let _entered = op.enter().unwrap();
    let pending = channel.link.begin(VERB_CHILD, ATTEMPT).unwrap();
    // Another holder keeps the mutex: each slice waits on, the last one refuses.
    let mut slices = 0;
    while pending.wait().is_ok() {
        slices += 1;
        assert!(slices < 10_000, "the wait outlives its cutoff");
    }
    assert!(Instant::now() >= cutoff);
    assert!(slices > 0, "it waited while the operation was live");
    drop(pending);
    no_child_bound(&channel);
}
