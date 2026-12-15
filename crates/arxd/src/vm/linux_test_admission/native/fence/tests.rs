//! Shared native guest rig (the real issuer fixture, the real guest ledger
//! over a private store, fake leaf control files) and fence admission tests.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    io,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use super::{FenceParts, GuestChild, GuestEntry, NativeLinuxFence, Placement, RequestScope};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::{Shutdown, application::tests::private_temp},
    store::vm::VmStore,
    vm::{
        VmPolicy,
        linux_bootstrap::channel::guarded_tests::guest_go,
        linux_test_admission::{
            AdmissionError, Binding, BootSubject, Check, ClockReading, Disposition, FileIdentity,
            GuestAck, Hierarchy, HostSample, Id, Idle, LinuxFence, Owner, Refusal, Result, Scope,
            ScopeRole, Sharing, Stamp, StorageSample, TimePair, VerityRole,
            native::{
                AttemptRecord, AttemptTransition as T, CgroupRootCandidate, GuestJournal,
                GuestMediaSource, GuestProducers, LedgerAuthority, LocalGuestJournal,
                ReleaseRouteKind, ReplayQuery, ReserveAttempt, StorageWriterGrant, VmStoreHandle,
                birth::GuestPipes,
                evidence::{ChildProbe, GuestLeaf, GuestWatchdog, charge},
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, sample_reserve, seed_origin,
                    seed_writer,
                },
            },
            network::NetworkReceipt,
            owner_custody::{
                AttemptKey,
                transfer_tests::{Fx, fixture, register, spawn_sleep},
            },
        },
        linux_test_live::native::WriteFence,
        qemu_distribution::EnrolledLinuxDistribution,
    },
};

const CLOSED: Option<Refusal> = Some(Refusal::GateClosed);
/// The fake leaf's attributed pid; registry metadata only.
pub(in crate::vm) const CHILD_PID: u32 = 4300;

/// Counts guarded acquisitions; refuses every one once `refuse` is set.
#[derive(Default)]
pub(in crate::vm) struct CountingFence {
    pub(in crate::vm) acquired: AtomicU32,
    pub(in crate::vm) refuse: AtomicBool,
}

impl WriteFence for CountingFence {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.acquired.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(()))
    }
}

#[derive(Default)]
pub(in crate::vm) struct Dog {
    pub(in crate::vm) fired: AtomicBool,
    pub(in crate::vm) renewed: AtomicU32,
}

impl GuestWatchdog for Dog {
    fn arm(&self, _: TimePair) -> Result<()> {
        Ok(())
    }
    fn renew(&self, _: TimePair) -> Result<()> {
        self.renewed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }
}

/// Rig producers: the exact binding, query and writer, plus a scripted
/// clock (popped from the end; empty means a fresh reading).
pub(in crate::vm) struct Producers {
    pub(in crate::vm) binding: Binding,
    pub(in crate::vm) req: ReserveAttempt,
    pub(in crate::vm) writer: StorageWriterGrant,
    pub(in crate::vm) clock: Mutex<Vec<Result<ClockReading>>>,
}

pub(in crate::vm) fn reading() -> ClockReading {
    ClockReading {
        utc_ms: NOW_MS,
        monotonic: Instant::now(),
    }
}

impl GuestProducers for Producers {
    fn clock(&self) -> Result<ClockReading> {
        let mut script = self.clock.lock().map_err(|_| Refusal::Deadline)?;
        script.pop().unwrap_or_else(|| Ok(reading()))
    }
    fn subject(&self, _: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)> {
        Err(Refusal::GateClosed)
    }
    fn query(&self, _: Owner, _: &BootSubject) -> Result<ReplayQuery> {
        Ok(self.req.query.clone())
    }
    fn binding(&self, _: &ReplayQuery) -> Result<Binding> {
        Ok(self.binding.clone())
    }
    fn reservation(&self, _: &Binding) -> Result<ReserveAttempt> {
        Ok(self.req.clone())
    }
    fn writer(&self) -> Result<StorageWriterGrant> {
        Ok(self.writer)
    }
    fn host(&self, _: &Binding) -> Result<HostSample> {
        Err(Refusal::GateClosed)
    }
    fn idle(&self, _: &Binding) -> Result<Idle> {
        Err(Refusal::GateClosed)
    }
    fn storage(&self, _: &Binding) -> Result<StorageSample> {
        Err(Refusal::GateClosed)
    }
    fn network(&self, _: &Binding) -> Result<NetworkReceipt> {
        Err(Refusal::GateClosed)
    }
    fn child(&self, _: &Binding, _: Id) -> Result<ChildProbe> {
        Err(Refusal::GateClosed)
    }
    fn watchdog(&self, _: &Binding) -> Result<Arc<dyn GuestWatchdog>> {
        Ok(Arc::new(Dog::default()))
    }
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>> {
        Err(Refusal::GateClosed)
    }
    fn cgroup_root(&self, _: &Binding) -> Result<CgroupRootCandidate> {
        Err(Refusal::GateClosed)
    }
    fn distribution(&self, _: &Binding) -> Result<EnrolledLinuxDistribution> {
        Err(Refusal::GateClosed)
    }
}

/// Writes the fake leaf's members and populated state.
pub(in crate::vm) fn set_leaf(dir: &std::path::Path, members: &[u32]) {
    let procs: String = members.iter().map(|p| p.to_string() + "\n").collect();
    let populated = u8::from(!members.is_empty());
    let stat = "nr_descendants 0\nnr_dying_descendants 0\n";
    fs::write(dir.join("cgroup.stat"), stat).unwrap();
    fs::write(dir.join("cgroup.procs"), procs).unwrap();
    let events = format!("populated {populated}\nfrozen 0\n");
    fs::write(dir.join("cgroup.events"), events).unwrap();
    fs::write(dir.join("cgroup.kill"), "").unwrap();
}

fn hierarchy(base: &Hierarchy, leaf: FileIdentity) -> Hierarchy {
    let dir = |b: u8| FileIdentity {
        volume: leaf.volume,
        file: [b; 16],
    };
    let roles = [
        (dir(1), ScopeRole::HostRoot, Sharing::Owner),
        (dir(2), ScopeRole::Slice, Sharing::Owner),
        (dir(3), ScopeRole::InstalledUnit, Sharing::Owner),
        (leaf, ScopeRole::Leaf, Sharing::VmOnly),
    ];
    let mut parent = None;
    let scopes = roles.map(|(directory, role, sharing)| {
        let scope = Scope {
            directory,
            parent,
            role,
            sharing,
        };
        parent = Some(directory);
        scope
    });
    Hierarchy::from_held_path(base.boot, base.namespace, base.mount, scopes).unwrap()
}

/// The fixture registry's birth id: `register` records pid 4300 started at
/// tick 9009, encoded as pid (LE) then start ticks (LE).
fn fixture_birth() -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&CHILD_PID.to_le_bytes());
    id[4..12].copy_from_slice(&9009_u64.to_le_bytes());
    id
}

/// One reserved attempt held by a registered fence entry.
pub(in crate::vm) struct Rig {
    _store_dir: tempfile::TempDir,
    pub(in crate::vm) cg: tempfile::TempDir,
    pub(in crate::vm) fx: Fx,
    pub(in crate::vm) store: Arc<VmStore>,
    pub(in crate::vm) producers: Arc<Producers>,
    pub(in crate::vm) parts: FenceParts,
    pub(in crate::vm) fence: NativeLinuxFence,
    pub(in crate::vm) key: AttemptKey,
    pub(in crate::vm) auth: LedgerAuthority,
    pub(in crate::vm) rev0: i64,
}

fn local(store: Arc<dyn VmStoreHandle>) -> Arc<dyn GuestJournal> {
    Arc::new(LocalGuestJournal::new(store).unwrap())
}

impl Rig {
    pub(in crate::vm) fn new(salt: u8) -> Self {
        Self::build(salt, local, true)
    }

    pub(in crate::vm) fn with_journal(
        salt: u8,
        journal: impl FnOnce(Arc<dyn VmStoreHandle>) -> Arc<dyn GuestJournal>,
    ) -> Self {
        Self::build(salt, journal, true)
    }

    /// The registered entry before any reservation (no record).
    fn build(
        salt: u8,
        journal: impl FnOnce(Arc<dyn VmStoreHandle>) -> Arc<dyn GuestJournal>,
        reserve: bool,
    ) -> Self {
        let (store_dir, cg, fx) = (private_temp(), tempfile::tempdir().unwrap(), fixture());
        fs::create_dir(cg.path().join("leaf")).unwrap();
        set_leaf(&cg.path().join("leaf"), &[]);
        let leaf = GuestLeaf::fake(File::open(cg.path()).unwrap(), "leaf").unwrap();
        fx.state.lock().unwrap().child_leaf = Some(leaf.identity());
        let store = Arc::new(VmStore::open(store_dir.path(), NOW_MS).unwrap());
        seed_writer(&store, 1, WRITER_BINDING_1);
        let writer = StorageWriterGrant {
            binding: WRITER_BINDING_1,
            epoch: 1,
        };
        let scope = fx.issuer.scope().unwrap();
        let auth = LedgerAuthority {
            scope,
            storage_writer: writer,
        };
        let mut req = sample_reserve(salt, &auth);
        seed_origin(&store, &mut req, salt);
        let mut binding = fx.binding.clone();
        binding.subject = req.query.subject;
        binding.hierarchy = hierarchy(&binding.hierarchy, leaf.identity());
        // `reserve` admits only the binding's own peak charge.
        (req.leaf, req.charge) = (leaf.identity(), charge(&binding).unwrap());
        req.endpoints = fx.issuer.derive_endpoints(&binding).unwrap();
        let handle: Arc<dyn VmStoreHandle> = store.clone();
        let journal = journal(handle);
        let rec = reserve.then(|| journal.reserve(&req, &auth).unwrap());
        let clock = Mutex::new(Vec::new());
        let producers = Arc::new(Producers {
            binding: binding.clone(),
            req: req.clone(),
            writer,
            clock,
        });
        let parts = FenceParts {
            issuer: Arc::clone(&fx.issuer),
            journal,
            producers: producers.clone(),
            installation: INSTALLATION,
            principal: req.query.principal.clone(),
        };
        let mut fence = NativeLinuxFence::open(parts.clone()).unwrap();
        let mut entry = GuestEntry::new(binding, req.query.clone(), req.endpoints, leaf);
        entry.record = rec.as_ref().map(|r| (r.operation_id(), r.revision));
        let key = entry.key();
        fence.register(entry).unwrap();
        Self {
            _store_dir: store_dir,
            cg,
            fx,
            store,
            producers,
            parts,
            fence,
            key,
            auth,
            rev0: rec.map_or(0, |r| r.revision),
        }
    }

    pub(in crate::vm) fn leaf_dir(&self) -> PathBuf {
        self.cg.path().join("leaf")
    }

    pub(in crate::vm) fn scope(&self, route: ReleaseRouteKind, start: Option<Arc<dyn WriteFence>>) {
        self.scope_ms(route, start, 5_000);
    }

    pub(in crate::vm) fn scope_ms(
        &self,
        route: ReleaseRouteKind,
        start: Option<Arc<dyn WriteFence>>,
        ms: u64,
    ) {
        self.scope_op(route, start, ms, None);
    }

    /// As [`Self::scope_ms`], carrying one operation context (ADR 0101 A.3).
    pub(in crate::vm) fn scope_op(
        &self,
        route: ReleaseRouteKind,
        start: Option<Arc<dyn WriteFence>>,
        ms: u64,
        operation: Option<crate::service::linux_test_installed::peer::OperationContext>,
    ) {
        let deadline = Instant::now() + Duration::from_millis(ms);
        let cancel = Shutdown::default();
        let scope = RequestScope {
            cancel,
            deadline,
            route,
            start,
            context: operation,
        };
        self.fence.scope_request(Some(scope));
    }

    pub(in crate::vm) fn with<R>(&self, f: impl FnOnce(&mut GuestEntry) -> R) -> R {
        let entry = self.fence.lookup(self.key).unwrap();
        let mut e = entry.lock().unwrap();
        f(&mut e)
    }

    pub(in crate::vm) fn commit(&self, steps: Vec<T>) {
        let entry = self.fence.lookup(self.key).unwrap();
        let mut e = entry.lock().unwrap();
        for step in steps {
            self.fence.commit(&mut e, step).unwrap();
        }
    }

    pub(in crate::vm) fn binding(&self) -> Binding {
        self.producers.binding.clone()
    }

    pub(in crate::vm) fn record(&self) -> AttemptRecord {
        let journal = &self.parts.journal;
        let found = journal.read_attempt(&self.producers.req.query, &self.auth);
        found.unwrap().unwrap()
    }

    /// Registers a real `sleep` child (the issuer holds its pidfd), places it
    /// in the fake leaf and records its birth. Returns its custody address.
    pub(in crate::vm) fn born(&self, secs: &str) -> GuestChild {
        let child = spawn_sleep(self.key.spawn_attempt_id(), secs);
        register(&self.fx.issuer, &self.binding(), Some(child));
        // The issuer still observes the registered original child.
        self.fx.issuer.child(&self.binding(), self.key).unwrap();
        let identity = fixture_birth();
        set_leaf(&self.leaf_dir(), &[CHILD_PID]);
        self.with(|e| {
            e.placement = Placement::Registered {
                identity,
                pid: CHILD_PID,
            };
        });
        self.commit(vec![
            T::LeafConfigured,
            T::SpawnIntent,
            T::BirthRecorded(identity),
        ]);
        GuestChild::new(self.key, identity)
    }

    /// Two finished drains (both write ends already closed).
    pub(in crate::vm) fn drains(&self) {
        let pipe = || io::pipe().map(|(r, _)| OwnedFd::from(r)).unwrap();
        let pipes = GuestPipes::start(pipe(), pipe()).unwrap();
        self.with(|e| e.pipes = Some(pipes));
    }

    /// Arms a real Go sender; returns the child end of the bootstrap pair.
    pub(in crate::vm) fn go(&self) -> OwnedFd {
        let (sender, child) = guest_go();
        self.with(|e| e.go = Some(sender));
        child
    }
}

#[test]
fn unavailable_producers_refuse_every_stage_before_effects() {
    let rig = Rig::new(0x01);
    let handle: Arc<dyn VmStoreHandle> = rig.store.clone();
    let issuer = Arc::clone(&rig.fx.issuer);
    let principal = rig.parts.principal.clone();
    let parts = FenceParts::dormant(issuer, handle, INSTALLATION, principal).unwrap();
    let mut fence = NativeLinuxFence::attach(parts, Arc::clone(&rig.fence.shared)).unwrap();
    fence.select(rig.key);
    let b = rig.binding();
    rig.scope(ReleaseRouteKind::Force, None);
    assert_eq!(fence.prior_disposition(b.owner, &b.subject).err(), CLOSED);
    for stage in [Check::Reserve, Check::Exec, Check::Resume, Check::Running] {
        assert!(fence.snapshot(stage).is_err());
    }
    assert!(fence.place_bootstrap(&b).is_err());
    assert!(fence.reserve(&b).is_err() && fence.prepare().is_err());
    assert!(fence.held_immutable(VerityRole::Executable).is_err());
    // Nothing was written and nothing was placed.
    assert_eq!(rig.record().revision, rig.rev0);
    assert!(rig.with(|e| matches!(e.placement, Placement::Unplaced)));
}

#[test]
fn clock_latch_refuses_after_failure_or_regression() {
    let rig = Rig::new(0x02);
    let early = reading();
    let later = ClockReading {
        monotonic: early.monotonic + Duration::from_millis(5),
        ..early
    };
    // Popped from the end: good, failure, then good again.
    *rig.producers.clock.lock().unwrap() = vec![Ok(later), Err(Refusal::GateClosed), Ok(early)];
    assert!(rig.fence.sample().is_ok());
    assert_eq!(rig.fence.sample().err(), CLOSED);
    assert!(
        rig.fence.sample().is_err(),
        "a recovered producer stays latched"
    );
    // The latched projection is the last good sample, never a zero clock.
    let latched = rig.fence.now();
    assert!(latched.utc_ms == NOW_MS && latched.monotonic == early.monotonic);
    let rig = Rig::new(0x03);
    *rig.producers.clock.lock().unwrap() = vec![Ok(early), Ok(later)];
    assert!(rig.fence.sample().is_ok());
    assert_eq!(rig.fence.sample().err(), Some(Refusal::Deadline));
    rig.scope(ReleaseRouteKind::Force, None);
    assert!(rig.fence.open_request().is_err());
}

#[test]
fn replay_finds_the_reserved_attempt_and_never_prepares_twice() {
    let mut rig = Rig::new(0x04);
    let b = rig.binding();
    let pending = Some(Disposition::Pending);
    assert_eq!(
        rig.fence.prior_disposition(b.owner, &b.subject),
        Ok(pending)
    );
    // The exact attempt cannot be registered (prepared) a second time.
    let leaf = GuestLeaf::fake(File::open(rig.cg.path()).unwrap(), "leaf").unwrap();
    let (query, ends) = (rig.producers.req.query.clone(), rig.producers.req.endpoints);
    let again = GuestEntry::new(b.clone(), query, ends, leaf);
    assert_eq!(rig.fence.register(again).err(), Some(Refusal::Spent));
    // A replayed or mismatched reservation writes nothing.
    rig.scope(ReleaseRouteKind::Force, None);
    assert!(rig.fence.reserve(&b).is_err());
    let mut other = b.clone();
    other.subject.boot_nonce = [0xee; 16];
    assert!(rig.fence.reserve(&other).is_err());
    assert_eq!(rig.record().revision, rig.rev0);
    // A query for another installation is refused before any read.
    let mut parts = rig.parts.clone();
    parts.installation = [0x22; 16];
    let mut foreign = NativeLinuxFence::open(parts).unwrap();
    let refused = foreign.prior_disposition(b.owner, &b.subject);
    assert_eq!(refused.err(), Some(Refusal::Binding));
}

#[test]
fn two_contenders_for_the_last_slot_leave_exactly_one_durable_charge() {
    let rig = Rig::build(0x07, local, false);
    let b = rig.binding();
    rig.scope(ReleaseRouteKind::Force, None);
    let shared = Arc::clone(&rig.fence.shared);
    let mut mine = NativeLinuxFence::attach(rig.parts.clone(), shared).unwrap();
    mine.select(rig.key);
    // A second custody (its own registry) holds the same attempt.
    let mut rival = NativeLinuxFence::open(rig.parts.clone()).unwrap();
    let leaf = GuestLeaf::fake(File::open(rig.cg.path()).unwrap(), "leaf").unwrap();
    let (query, ends) = (rig.producers.req.query.clone(), rig.producers.req.endpoints);
    rival
        .register(GuestEntry::new(b.clone(), query, ends, leaf))
        .unwrap();
    rival.scope_request(rig.fence.request());
    let gate = std::sync::Barrier::new(2);
    let race = |mut fence: NativeLinuxFence| {
        gate.wait();
        fence.reserve(&b).is_ok()
    };
    let won = std::thread::scope(|s| {
        let (a, c) = (s.spawn(|| race(mine)), s.spawn(|| race(rival)));
        [a.join().unwrap(), c.join().unwrap()]
    });
    assert_eq!(won.iter().filter(|w| **w).count(), 1);
    let charge = rig.parts.journal.active_charge(INSTALLATION, &rig.auth);
    assert_eq!(charge.unwrap().unwrap().charge, rig.producers.req.charge);
    // A different subject with a valid origin finds the slot taken.
    let mut other = sample_reserve(0x08, &rig.auth);
    seed_origin(&rig.store, &mut other, 0x08);
    let busy = rig.parts.journal.reserve(&other, &rig.auth).err();
    assert_eq!(busy, Some(AdmissionError::Refused(Refusal::Ledger)));
}

#[test]
fn watchdog_renewal_needs_the_exact_live_child_and_an_unfired_dog() {
    let mut rig = Rig::new(0x05);
    let child = rig.born("30");
    let dog = Arc::new(Dog::default());
    rig.with(|e| e.watchdog = Some(dog.clone()));
    let until = TimePair {
        monotonic: Instant::now(),
        utc_ms: NOW_MS,
    };
    rig.fence.renew_watchdog(&child, until).unwrap();
    let wrong = GuestChild::new(rig.key, [9; 16]);
    let refused = rig.fence.renew_watchdog(&wrong, until);
    assert_eq!(refused.err(), Some(Refusal::Child));
    dog.fired.store(true, Ordering::SeqCst);
    let refused = rig.fence.renew_watchdog(&child, until);
    assert_eq!(refused.err(), Some(Refusal::Child));
    assert_eq!(dog.renewed.load(Ordering::SeqCst), 1);
    rig.fx.issuer.signal_registered(rig.key).unwrap();
}

#[test]
fn guest_ack_is_taken_once_and_must_name_the_exact_attempt() {
    let mut rig = Rig::new(0x06);
    let b = rig.binding();
    let ack = |subject, endpoint| GuestAck {
        subject,
        endpoint,
        captured: Stamp {
            monotonic: Instant::now(),
            utc_ms: None,
        },
    };
    let guest = rig.producers.req.endpoints.guest;
    rig.fence.stage_ack(ack(b.subject, guest)).unwrap();
    assert!(rig.fence.guest_ack().unwrap().is_some());
    assert!(rig.fence.guest_ack().unwrap().is_none());
    rig.fence.stage_ack(ack(b.subject, [0x5a; 16])).unwrap();
    assert_eq!(rig.fence.guest_ack().err(), Some(Refusal::Binding));
}
