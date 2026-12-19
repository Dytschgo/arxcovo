use super::network::{GuestNetwork, Listener};
use super::owner_custody::fixtures::{child_rights, endpoints, scope};
use super::*;
use crate::{
    service::launch::actor_leaf::{CgroupTree, delegated_workload},
    vm::qemu_args::NETWORK,
};
use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{Arc, Mutex, MutexGuard},
};

use crate::mcp::vm::linux_test_run::{BootIdentity, ReadinessWitness};

const CHILD: Id = [80; 16];
const ENDPOINTS: EndpointBinding = EndpointBinding {
    monitor: [81; 16],
    guest: [82; 16],
};
const SIBLING: Id = [83; 16];
const NOW_UTC: i64 = 10_000_000;

fn file(key: u8) -> FileIdentity {
    FileIdentity {
        volume: 1,
        file: [key; 16],
    }
}

fn cpus(value: &str) -> Cpus {
    Cpus::parse(value.as_bytes()).unwrap()
}

fn immutable(key: u8) -> ImmutableAsset {
    ImmutableAsset {
        held: file(key),
        anchor: file(key),
        pin: ArtifactPin {
            size: 2,
            sha256: super::super::qualification_record::digest(&[key; 2]),
        },
        verity: [key + 1; 32],
    }
}

fn make_hierarchy() -> Hierarchy {
    let scopes = [
        (ScopeRole::HostRoot, Sharing::Owner),
        (ScopeRole::Slice, Sharing::Owner),
        (ScopeRole::InstalledUnit, Sharing::VmOnly),
        (ScopeRole::Delegation, Sharing::VmOnly),
        (ScopeRole::Leaf, Sharing::VmOnly),
    ]
    .into_iter()
    .zip(0_u8..)
    .map(|((role, sharing), index)| Scope {
        directory: file(index),
        parent: index.checked_sub(1).map(file),
        role,
        sharing,
    });
    Hierarchy::from_held_path([28; 16], [29; 16], [30; 16], scopes).unwrap()
}

#[test]
fn fresh_m1_workload_leaf_inherits_controls_required_by_admission() {
    struct M1Controls<T> {
        tree: T,
        path: [(FileIdentity, usize); 6],
    }

    impl<T: CgroupTree<Dir = usize>> HeldControls for M1Controls<T> {
        fn read(&self, directory: FileIdentity, control: Control) -> Result<impl Read> {
            let (_, dir) = self
                .path
                .iter()
                .find(|(identity, _)| *identity == directory)
                .ok_or(Refusal::Hierarchy)?;
            self.tree
                .read(dir, control.filename())
                .map(Cursor::new)
                .map_err(|_| Refusal::Control)
        }

        fn write_leaf(&mut self, _: FileIdentity, _: Control, _: &str) -> Result<()> {
            panic!("resource checks only read controls");
        }
    }

    for (subtree, expected) in [
        (None, Ok(())),
        (Some(&b"cpuset cpu memory\n"[..]), Err(Refusal::Hierarchy)),
        (Some(&b""[..]), Err(Refusal::Hierarchy)),
    ] {
        let (tree, dirs) = delegated_workload(subtree);
        let path = dirs.map(|dir| {
            let node = tree.meta(&dir).unwrap().node;
            let identity = FileIdentity {
                volume: node.dev,
                file: u128::from(node.ino).to_le_bytes(),
            };
            (identity, dir)
        });
        let controls = M1Controls { tree, path };
        let roles = [
            (ScopeRole::HostRoot, Sharing::Owner),
            (ScopeRole::Slice, Sharing::Owner),
            (ScopeRole::InstalledUnit, Sharing::VmOnly),
            (ScopeRole::Delegation, Sharing::VmOnly),
            (ScopeRole::Delegation, Sharing::VmOnly),
            (ScopeRole::Leaf, Sharing::VmOnly),
        ];
        let mut parent = None;
        let scopes = path
            .into_iter()
            .zip(roles)
            .map(|((directory, _), (role, sharing))| {
                let scope = Scope {
                    directory,
                    parent,
                    role,
                    sharing,
                };
                parent = Some(directory);
                scope
            });
        let now = Instant::now() + CLOCK_SHIFT;
        let mut binding = make_binding(now);
        binding.hierarchy =
            Hierarchy::from_held_path([28; 16], [29; 16], [30; 16], scopes).unwrap();
        let sample = make_snapshot(
            &binding,
            ClockReading {
                monotonic: now,
                utc_ms: NOW_UTC,
            },
        );
        let check = ResourceCheck::new(
            &sample.host,
            &binding.peak,
            VmPolicy::default(),
            binding.recipe.max_ram,
        )
        .unwrap();
        assert_eq!(
            check.check(&controls, &binding.hierarchy),
            expected,
            "subtree {subtree:?}"
        );
    }
}

fn make_plan() -> Plan {
    Plan {
        code: "/held/code".into(),
        vars: "/held/vars".into(),
        disk: "/held/disk".into(),
        seed: "/held/seed".into(),
        golden: Some("/held/golden".into()),
        qmp: "/held/qmp.sock".into(),
        guest: "/held/guest.sock".into(),
        descriptors: vec![Descriptor {
            number: 3,
            object: file(42),
        }],
    }
}

pub(super) fn make_binding(now: Instant) -> Binding {
    let until = TimePair {
        monotonic: now + Duration::from_mins(1),
        utc_ms: NOW_UTC + 60_000,
    };
    let owner = Owner {
        uid: 1000,
        primary_gid: 1001,
        peer: [20; 16],
        session: [21; 16],
    };
    Binding {
        owner,
        owner_scope: scope(owner, [37; 16]),
        subject: BootSubject {
            store: [22; 16],
            operation: [23; 16],
            action: Action::Start,
            phase: [24; 16],
            vm: [25; 16],
            generation: [26; 16],
            boot_nonce: [27; 16],
        },
        hierarchy: make_hierarchy(),
        claim: Claim {
            id: [31; 16],
            writer_epoch: [32; 16],
            workspace_mount: [33; 16],
            outer_mount: [34; 16],
        },
        recipe: RecipePin {
            digest: [35; 32],
            max_ram: 8 * GIB,
        },
        assets: Assets {
            qemu: immutable(41),
            code: immutable(42),
            vars: file(43),
            disk: file(44),
            seed: immutable(45),
            golden: Some(immutable(46)),
            runtime_closure: [36; 32],
        },
        issuer_epoch: [37; 16],
        activity_source: [38; 16],
        peak: Peak {
            vcpus: 4,
            cpus: cpus("0-3"),
            guest_bytes: 4 * GIB,
            leaf_overhead: Some(2 * GIB),
            external_overhead: Some(0),
            tasks: 48,
            disk_bytes: GIB,
            inodes: 5,
        },
        validity: Validity {
            issued: TimePair {
                monotonic: now,
                utc_ms: NOW_UTC,
            },
            lease: until,
            operation: until,
            phase: until,
            claim: until,
        },
        network: NetworkSubject {
            host_boot: [28; 16],
            stack: [39; 32],
            recipe: [35; 32],
        },
        plan: make_plan(),
    }
}

fn make_snapshot(binding: &Binding, now: ClockReading) -> Snapshot {
    let stamp = Stamp {
        monotonic: now.monotonic,
        utc_ms: Some(now.utc_ms),
    };
    let idle = Idle {
        owner: binding.owner,
        boot: binding.hierarchy.boot,
        source: binding.activity_source,
        continuous_from: now.monotonic.checked_sub(IDLE_MIN).unwrap(),
        source_capture: stamp,
    };
    let accounting = binding
        .hierarchy
        .scopes
        .iter()
        .map(|scope| ScopeAccounting {
            directory: scope.directory,
            outstanding: Counts::default(),
            bandwidth: Rate::whole(0),
            materialized: None,
        })
        .collect();
    let growth = StorageGrowth {
        bytes: binding.peak.disk_bytes,
        inodes: binding.peak.inodes,
    };
    Snapshot {
        binding: binding.clone(),
        stamp,
        idle: Some(idle),
        host: HostSample {
            possible_cpus: cpus("0-8"),
            online: cpus("0-8"),
            owner_eligible: cpus("0-8"),
            child_affinity: None,
            mem_available_kib: 22 * (GIB / 1024),
            page_size: 4096,
            outstanding_host_bytes: 0,
            materialized_host_bytes: 0,
            accounting,
        },
        storage: StorageSample {
            workspace: growth,
            outer: growth,
            pending: growth,
        },
        network: Some(NetworkReceipt {
            subject: binding.network,
            issued: binding.validity.issued,
            expires: binding.validity.lease,
            challenge: [47; 16],
            completed_challenge: [47; 16],
            guest: GuestNetwork::RestrictedDhcp,
            witnesses: [Listener {
                positive_control: true,
                tcp_accepts: 0,
                udp_receipts: 0,
                settled: true,
            }; 4],
        }),
        channels: Channels {
            qmp_endpoint: ENDPOINTS.monitor,
            guest_endpoint: ENDPOINTS.guest,
            peer: None,
            custody: endpoints(binding, ENDPOINTS, None),
            publication_disabled: true,
        },
        argv: binding
            .plan
            .arguments(&binding.peak, &binding.assets)
            .unwrap(),
        descriptors: binding.plan.descriptors.clone(),
        child: None,
        paused: None,
    }
}

#[derive(Clone, Copy)]
enum Handoff {
    Normal,
    Eof,
    Uncertain,
    LostAfterEffect,
    Stall,
    Cancelled,
}

struct Machine {
    now: ClockReading,
    snapshot: Snapshot,
    files: BTreeMap<(u8, Control), Vec<u8>>,
    bad_readback: Option<Control>,
    missing_authority: Option<(Check, Refusal)>,
    asset_fault: Option<AssetFault>,
    final_fault: Option<Refusal>,
    final_idle: Option<Idle>,
    handoff: Handoff,
    placed: usize,
    journal: Vec<(Id, Gate)>,
    execs: usize,
    resumes: usize,
    stopped: usize,
    watchdog: Option<TimePair>,
    ack: Option<GuestAck>,
    stop_proof: StopProof,
    commit_fails: bool,
    active: Option<Id>,
    results: BTreeMap<Id, RecordedDisposition>,
    sibling: Option<Id>,
}

struct RecordedDisposition {
    owner: Owner,
    subject: BootSubject,
    disposition: Disposition,
}

#[derive(Clone, Copy)]
enum AssetFault {
    ExecutableBytes,
    CodeVerity,
    CodeWritable,
    ExecutableAnchor,
}

impl Machine {
    fn set(&mut self, node: u8, control: Control, value: &(impl ToString + ?Sized)) {
        self.files
            .insert((node, control), value.to_string().into_bytes());
    }

    fn assert_effects(&self, placed: usize, execs: usize, resumes: usize) {
        assert_eq!(
            (self.placed, self.execs, self.resumes),
            (placed, execs, resumes)
        );
        assert_eq!(self.sibling, Some(SIBLING));
    }
}

#[derive(Clone)]
pub(in crate::vm) struct Fence(Arc<Mutex<Machine>>);

impl Fence {
    fn state(&self) -> MutexGuard<'_, Machine> {
        self.0.lock().unwrap()
    }
}

pub(in crate::vm) struct HeldChild(Id);

impl ChildCustody for HeldChild {
    fn identity(&self) -> Id {
        self.0
    }
}

impl HeldControls for Fence {
    fn read(&self, directory: FileIdentity, control: Control) -> Result<impl Read> {
        let state = self.state();
        state
            .files
            .get(&(directory.file[0], control))
            .cloned()
            .map(Cursor::new)
            .ok_or(Refusal::Control)
    }

    fn write_leaf(&mut self, leaf: FileIdentity, control: Control, value: &str) -> Result<()> {
        assert_eq!(leaf, file(4));
        let mut state = self.state();
        assert_eq!(state.placed, 0);
        let value = if state.bad_readback == Some(control) {
            match control {
                Control::MemoryMax => {
                    state.set(4, control, &(decimal(value)? + 4096));
                    return Ok(());
                }
                Control::Cpus => "0-4",
                _ => "max",
            }
        } else {
            value
        };
        state.set(4, control, value);
        if control == Control::Cpus {
            state.set(4, Control::EffectiveCpus, value);
        }
        Ok(())
    }
}

impl LinuxFence for Fence {
    type Child = HeldChild;

    fn prior_disposition(
        &mut self,
        owner: Owner,
        subject: &BootSubject,
    ) -> Result<Option<Disposition>> {
        let state = self.state();
        if owner != state.snapshot.binding.owner {
            return Err(Refusal::Binding);
        }
        match state.results.get(&subject.operation) {
            Some(recorded) if recorded.owner == owner && recorded.subject == *subject => {
                Ok(Some(recorded.disposition))
            }
            Some(_) => Err(Refusal::Binding),
            None => Ok(None),
        }
    }

    fn now(&self) -> ClockReading {
        self.state().now
    }

    fn snapshot(&mut self, check: Check) -> Result<Snapshot> {
        let state = self.state();
        if let Some((when, reason)) = state.missing_authority
            && check == when
        {
            return Err(reason);
        }
        Ok(state.snapshot.clone())
    }

    fn held_immutable(&self, role: VerityRole) -> Result<(HeldImmutable, impl Read)> {
        let state = self.state();
        let immutable = match role {
            VerityRole::Executable => state.snapshot.binding.assets.qemu,
            VerityRole::UefiCode => state.snapshot.binding.assets.code,
        };
        let mut observed = HeldImmutable {
            identity: immutable.held,
            anchor: immutable.anchor,
            readonly_regular: true,
            measured_verity: immutable.verity,
        };
        let mut bytes = [immutable.held.file[0]; 2];
        match (role, state.asset_fault) {
            (VerityRole::Executable, Some(AssetFault::ExecutableBytes)) => bytes[1] = 0,
            (VerityRole::Executable, Some(AssetFault::ExecutableAnchor)) => {
                observed.anchor = file(99);
            }
            (VerityRole::UefiCode, Some(AssetFault::CodeVerity)) => {
                observed.measured_verity = [99; 32];
            }
            (VerityRole::UefiCode, Some(AssetFault::CodeWritable)) => {
                observed.readonly_regular = false;
            }
            _ => (),
        }
        Ok((observed, Cursor::new(bytes)))
    }

    fn final_idle(&mut self, _: &Binding, snapshot: &Snapshot) -> Result<Idle> {
        let state = self.state();
        if let Some(reason) = state.final_fault {
            return Err(reason);
        }
        state
            .final_idle
            .or(snapshot.idle)
            .ok_or(Refusal::IdleUnverified)
    }

    fn reserve(&mut self, binding: &Binding) -> std::result::Result<(), AdmissionError> {
        if let Some(previous) = self.prior_disposition(binding.owner, &binding.subject)? {
            return Err(AdmissionError::Replay(previous));
        }
        let mut state = self.state();
        let operation = binding.subject.operation;
        if state.active.is_some() {
            return Err(Refusal::Ledger.into());
        }
        state.active = Some(operation);
        state.results.insert(
            operation,
            RecordedDisposition {
                owner: binding.owner,
                subject: binding.subject,
                disposition: Disposition::Pending,
            },
        );
        Ok(())
    }

    fn place_bootstrap(&mut self, binding: &Binding) -> Result<HeldChild> {
        let mut state = self.state();
        let owner = binding.owner;
        assert_eq!(state.active, Some(binding.subject.operation));
        state.placed += 1;
        state.snapshot.host.child_affinity = Some(binding.peak.cpus.clone());
        state.snapshot.child = Some(Child {
            identity: CHILD,
            leaf: binding.hierarchy.leaf()?,
            uids: [owner.uid; 4],
            gids: [owner.primary_gid; 4],
            rights: child_rights(binding, CHILD),
            kvm_probe_process: CHILD,
            kvm_api: 12,
        });
        Ok(HeldChild(CHILD))
    }

    fn journal_gate(&mut self, child: &HeldChild, gate: Gate) -> Result<()> {
        self.state().journal.push((child.identity(), gate));
        Ok(())
    }

    fn release_gate(&mut self, child: &HeldChild, gate: Gate, permit: ReleaseGate) -> Dispatch {
        let child = child.identity();
        let mut state = self.state();
        assert_eq!(state.journal.last(), Some(&(child, gate)));
        assert_eq!(child, CHILD);
        match state.handoff {
            Handoff::Eof => return Dispatch::Refused(Refusal::GateClosed),
            Handoff::Uncertain => return Dispatch::Uncertain,
            Handoff::Stall => state.now.monotonic += FRESHNESS + Duration::from_nanos(1),
            Handoff::Cancelled => return Dispatch::Refused(Refusal::Cancelled),
            Handoff::Normal | Handoff::LostAfterEffect => (),
        }
        let deadline = permit.watchdog();
        let released = match permit.authorize(state.now) {
            Ok(released) => released,
            Err(reason) => return Dispatch::Refused(reason),
        };
        match gate {
            Gate::Exec => {
                state.execs += 1;
                state.snapshot.channels.peer = Some(child);
                state.snapshot.channels.custody =
                    endpoints(&state.snapshot.binding, ENDPOINTS, Some(child));
                state.snapshot.paused = Some(PausedProof {
                    process: child,
                    peer: ENDPOINTS.monitor,
                    kvm_present_enabled: true,
                    non_running_prelaunch: true,
                });
            }
            Gate::Resume => {
                state.resumes += 1;
                state.watchdog = Some(deadline);
            }
        }
        if matches!(state.handoff, Handoff::LostAfterEffect) {
            Dispatch::Uncertain
        } else {
            Dispatch::Sent(released)
        }
    }

    fn guest_ack(&mut self) -> Result<Option<GuestAck>> {
        Ok(self.state().ack)
    }

    fn quiesce(&mut self, _: &Binding, child: Option<&HeldChild>) -> StopProof {
        let mut state = self.state();
        state.stopped += 1;
        if state.placed == 0 {
            return StopProof::Closed(ClosedAttempt {
                child: ChildClosure::NeverPlaced,
                empty_leaf: Some(file(4)),
                closed_endpoints: Some(ENDPOINTS),
                workers_joined: true,
                forced: false,
            });
        }
        assert_eq!(child.map(ChildCustody::identity), Some(CHILD));
        state.stop_proof
    }

    fn settle(&mut self, binding: &Binding, disposition: Disposition) -> Result<()> {
        let mut state = self.state();
        if state.commit_fails {
            return Err(Refusal::CleanupUnconfirmed);
        }
        assert_eq!(state.active.take(), Some(binding.subject.operation));
        state
            .results
            .get_mut(&binding.subject.operation)
            .unwrap()
            .disposition = disposition;
        Ok(())
    }

    fn renew_watchdog(&mut self, child: &HeldChild, deadline: TimePair) -> Result<()> {
        let mut state = self.state();
        assert_eq!(child.identity(), CHILD);
        before(state.now, state.watchdog.ok_or(Refusal::Deadline)?)?;
        state.watchdog = Some(deadline);
        Ok(())
    }
}

struct Fixture {
    now: ClockReading,
    binding: Binding,
    fence: Fence,
    backend: LinuxTest<Fence>,
}

const CLOCK_SHIFT: Duration = Duration::from_hours(1);

impl Fixture {
    fn new() -> Self {
        Self::at(Instant::now() + CLOCK_SHIFT)
    }

    fn at(monotonic: Instant) -> Self {
        let now = ClockReading {
            utc_ms: NOW_UTC,
            monotonic,
        };
        let binding = make_binding(now.monotonic);
        let snapshot = make_snapshot(&binding, now);
        let stop_proof = StopProof::Closed(closed_child());
        let mut state = Machine {
            now,
            snapshot,
            files: BTreeMap::new(),
            bad_readback: None,
            missing_authority: None,
            asset_fault: None,
            final_fault: None,
            final_idle: None,
            handoff: Handoff::Normal,
            placed: 0,
            journal: Vec::new(),
            execs: 0,
            resumes: 0,
            stopped: 0,
            watchdog: None,
            ack: None,
            stop_proof,
            commit_fails: false,
            active: None,
            results: BTreeMap::new(),
            sibling: Some(SIBLING),
        };
        for index in 0_u8..=4 {
            state.set(index, Control::Controllers, "cpu cpuset memory pids io\n");
            state.set(
                index,
                Control::Subtree,
                if index == 4 {
                    "\n"
                } else {
                    "cpu cpuset memory pids\n"
                },
            );
            state.set(index, Control::EffectiveCpus, "0-8\n");
            if index == 0 {
                continue; // True root omissions.
            }
            state.set(index, Control::Kind, "domain\n");
            state.set(index, Control::Partition, "member\n");
            state.set(
                index,
                Control::CpuMax,
                if index == 2 {
                    "400000 100000\n"
                } else {
                    "max 100000\n"
                },
            );
            if index == 2 {
                state.set(index, Control::MemoryMax, &(6 * GIB));
            } else {
                state.set(index, Control::MemoryMax, "max");
            }
            state.set(
                index,
                Control::PidsMax,
                if index == 2 { "48" } else { "max" },
            );
            state.set(index, Control::MemoryCurrent, "0\n");
            state.set(index, Control::PidsCurrent, "0\n");
        }
        Self {
            now,
            binding,
            fence: Fence(Arc::new(Mutex::new(state))),
            backend: LinuxTest::new(),
        }
    }

    fn reserve(&self) -> std::result::Result<AdmissionAuthority<Fence>, AdmissionError> {
        LinuxTest::reserve(
            self.fence.clone(),
            self.binding.owner,
            &self.binding.subject,
            VmPolicy::default(),
            |_| Ok((Box::new(self.binding.clone()), ENDPOINTS)),
        )
    }

    fn start(&mut self) -> LinuxSession<Fence> {
        let authority = self.reserve().unwrap();
        self.backend.start(authority).expect("authorized exec")
    }

    fn assert_refused(&self, reason: Refusal) {
        assert_eq!(self.reserve().err(), Some(reason.into()));
        self.fence.state().assert_effects(0, 0, 0);
    }

    fn rebinding(&mut self) {
        let mut state = self.fence.state();
        state.snapshot.binding = self.binding.clone();
        state.snapshot.channels.custody =
            endpoints(&self.binding, ENDPOINTS, state.snapshot.channels.peer);
        state.snapshot.argv = self
            .binding
            .plan
            .arguments(&self.binding.peak, &self.binding.assets)
            .unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::vm) enum ReadinessCase {
    Running,
    RefusedRunningCheck,
    ExpiredWatchdog,
}

pub(in crate::vm) struct BridgeSession {
    boot: BootIdentity,
    fixture: Fixture,
    session: LinuxSession<Fence>,
}

impl BridgeSession {
    pub(in crate::vm) fn start(boot: BootIdentity) -> Self {
        let mut fixture = Fixture::at(Instant::now() + CLOCK_SHIFT);
        fixture.binding.owner.peer = boot.vm.owner;
        fixture.binding.owner_scope = scope(fixture.binding.owner, fixture.binding.issuer_epoch);
        fixture.binding.subject.vm = boot.vm.vm_id;
        fixture.binding.subject.generation = boot.vm.generation;
        fixture.binding.subject.boot_nonce = boot.boot_id;
        fixture.binding.claim.id = boot.vm.claim;
        {
            let mut state = fixture.fence.state();
            state.snapshot.idle.as_mut().unwrap().owner = fixture.binding.owner;
        }
        fixture.rebinding();
        let mut session = fixture.start();
        LinuxTest::resume(&mut session).unwrap();
        Self {
            boot,
            fixture,
            session,
        }
    }

    pub(in crate::vm) fn ready(
        &mut self,
        witness: ReadinessWitness,
        observed: Instant,
        case: ReadinessCase,
    ) -> bool {
        assert_eq!(witness.boot(), self.boot);
        let previous = {
            let mut state = self.fixture.fence.state();
            state.now.monotonic = Instant::now() + CLOCK_SHIFT;
            state.snapshot.stamp.monotonic = state.now.monotonic;
            let stamp = state.snapshot.stamp;
            state.snapshot.idle.as_mut().unwrap().source_capture = stamp;
            state.ack = Some(GuestAck {
                subject: self.fixture.binding.subject,
                endpoint: ENDPOINTS.guest,
                captured: Stamp {
                    monotonic: observed + CLOCK_SHIFT,
                    utc_ms: None,
                },
            });
            match case {
                ReadinessCase::Running => (),
                ReadinessCase::RefusedRunningCheck => {
                    state.missing_authority = Some((Check::Running, Refusal::OwnerActive));
                }
                ReadinessCase::ExpiredWatchdog => {
                    state.watchdog.as_mut().unwrap().monotonic = state.now.monotonic;
                }
            }
            state.watchdog.unwrap().monotonic
        };
        let result = LinuxTest::ready(&mut self.session);
        match case {
            ReadinessCase::Running => {
                assert_eq!(result, Ok(true));
                assert!(self.fixture.fence.state().watchdog.unwrap().monotonic > previous);
            }
            ReadinessCase::RefusedRunningCheck => assert_eq!(result, Err(Refusal::OwnerActive)),
            ReadinessCase::ExpiredWatchdog => assert_eq!(result, Err(Refusal::Deadline)),
        }
        result == Ok(true)
    }
}

fn closed_child() -> ClosedAttempt {
    ClosedAttempt {
        child: ChildClosure::Reaped(CHILD),
        empty_leaf: Some(file(4)),
        closed_endpoints: Some(ENDPOINTS),
        workers_joined: true,
        forced: false,
    }
}

fn stop_and_release(session: &mut LinuxSession<Fence>) -> Result<Disposition> {
    LinuxTest::stop(session)?;
    LinuxTest::release(session)
}

#[test]
fn equality_admits_once_and_leaves_five_cpus_and_sixteen_gib() {
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    assert_eq!(
        fixture.reserve().err(),
        Some(AdmissionError::Replay(Disposition::Pending))
    );
    LinuxTest::resume(&mut session).unwrap();
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Spent));
    let mut state = fixture.fence.state();
    state.assert_effects(1, 1, 1);
    assert_eq!(state.files[&(4, Control::EffectiveCpus)].as_slice(), b"0-3");
    assert_eq!(
        state.files[&(4, Control::CpuMax)].as_slice(),
        b"400000 100000"
    );
    assert_eq!(
        state.files[&(4, Control::MemoryMax)].as_slice(),
        (6 * GIB).to_string().as_bytes()
    );
    assert_eq!(state.files[&(4, Control::PidsMax)].as_slice(), b"48");
    assert_eq!(state.files[&(4, Control::SwapMax)].as_slice(), b"0");
    state.ack = Some(GuestAck {
        subject: fixture.binding.subject,
        endpoint: ENDPOINTS.guest,
        captured: state.snapshot.stamp,
    });
    drop(state);
    assert!(LinuxTest::ready(&mut session).unwrap());
    assert_eq!(stop_and_release(&mut session), Ok(Disposition::Released));
    assert_eq!(
        LinuxTest::reserve(
            fixture.fence.clone(),
            fixture.binding.owner,
            &fixture.binding.subject,
            VmPolicy::default(),
            |_| panic!("replay must not prepare a new attempt"),
        )
        .err(),
        Some(AdmissionError::Replay(Disposition::Released))
    );
    fixture.fence.state().assert_effects(1, 1, 1);
}

#[test]
fn individual_cpu_byte_and_task_deficits_refuse() {
    for (control, value, reason) in [
        (Control::CpuMax, "300000 100000".to_owned(), Refusal::Cpu),
        (Control::EffectiveCpus, "0-2".to_owned(), Refusal::Cpu),
        (Control::MemoryMax, (6 * GIB - 1).to_string(), Refusal::Ram),
        (Control::PidsMax, "47".to_owned(), Refusal::Tasks),
    ] {
        let fixture = Fixture::new();
        fixture.fence.state().set(2, control, &value);
        fixture.assert_refused(reason);
    }
    let fixture = Fixture::new();
    fixture.fence.state().snapshot.host.outstanding_host_bytes = 1;
    fixture.assert_refused(Refusal::Ram);
}

#[test]
fn missing_controllers_or_interfaces_fail_at_every_edge() {
    for index in 0_u8..=4 {
        for controller in CONTROLLERS {
            for control in [Control::Controllers, Control::Subtree] {
                if index == 4 && control == Control::Subtree {
                    continue;
                }
                let fixture = Fixture::new();
                let available = CONTROLLERS
                    .into_iter()
                    .filter(|c| *c != controller)
                    .collect::<Vec<_>>()
                    .join(" ");
                fixture.fence.state().set(index, control, &available);
                fixture.assert_refused(Refusal::Hierarchy);
            }
        }
    }
    for control in [
        Control::CpuMax,
        Control::MemoryMax,
        Control::MemoryCurrent,
        Control::PidsMax,
        Control::PidsCurrent,
        Control::EffectiveCpus,
    ] {
        let fixture = Fixture::new();
        fixture.fence.state().files.remove(&(2, control));
        fixture.assert_refused(Refusal::Control);
    }
}

#[test]
fn malformed_control_and_hierarchy_fail_closed() {
    for (control, value, reason) in [
        (
            Control::Subtree,
            "+cpu cpuset memory pids",
            Refusal::Control,
        ),
        (
            Control::Subtree,
            "cpu cpuset memory pids cpu",
            Refusal::Control,
        ),
        (Control::Kind, "domain threaded", Refusal::Hierarchy),
        (Control::Partition, "isolated", Refusal::Hierarchy),
        (Control::EffectiveCpus, "", Refusal::Control),
        (Control::EffectiveCpus, "3-1", Refusal::Control),
        (Control::EffectiveCpus, "0-4,4-8", Refusal::Control),
        (Control::EffectiveCpus, "0-9", Refusal::Cpu),
        (Control::EffectiveCpus, "7,8", Refusal::Cpu),
        (Control::EffectiveCpus, "0-4294967295", Refusal::Control),
        (Control::CpuMax, "max 100000 extra", Refusal::Control),
        (Control::CpuMax, "max\n100000", Refusal::Control),
        (Control::CpuMax, "999 100000", Refusal::Control),
        (
            Control::CpuMax,
            "18446744073709551616 100000",
            Refusal::Control,
        ),
        (Control::MemoryCurrent, "-1", Refusal::Control),
        (Control::MemoryCurrent, "0\0", Refusal::Control),
        (Control::PidsCurrent, "+0", Refusal::Control),
        (Control::PidsCurrent, "0\n\n", Refusal::Control),
    ] {
        let fixture = Fixture::new();
        fixture.fence.state().set(4, control, value);
        fixture.assert_refused(reason);
    }
    let fixture = Fixture::new();
    fixture
        .fence
        .state()
        .set(4, Control::PidsCurrent, &"0".repeat(4097));
    fixture.assert_refused(Refusal::Control);

    let mut fixture = Fixture::new();
    fixture.binding.hierarchy.scopes.remove(1);
    fixture.rebinding();
    fixture.fence.state().snapshot.host.accounting.remove(1);
    fixture.assert_refused(Refusal::Hierarchy);
}

#[test]
fn rational_limits_and_local_counter_headrooms() {
    let (fraction, period) = Rate::parse("150000 100000").unwrap();
    assert_eq!(Rate::parse("max 200000"), Ok((None, 200_000)));
    let fraction = Rate {
        quota: fraction.unwrap(),
        period,
    };
    let different = Rate {
        quota: 310_000,
        period: 200_000,
    };
    let capacity = different.min(fraction).unwrap();
    assert_eq!(capacity, fraction);
    assert_eq!(capacity.remaining(Sharing::VmOnly, Rate::whole(0)), Ok(1));
    assert_eq!(capacity.remaining(Sharing::Owner, Rate::whole(0)), Ok(0));
    assert_eq!(
        capacity.remaining(
            Sharing::VmOnly,
            Rate {
                quota: 1,
                period: 2
            }
        ),
        Ok(1)
    );
    assert_eq!(
        capacity.remaining(
            Sharing::VmOnly,
            Rate {
                quota: 1,
                period: 1
            }
        ),
        Ok(0)
    );
    assert!(Rate::parse(&format!("{} 100000", MAX_QUOTA + 1)).is_err());

    let mut fixture = Fixture::new();
    fixture.binding.peak.leaf_overhead = Some(GIB);
    fixture.binding.peak.tasks = 20;
    fixture.binding.peak.vcpus = 1;
    fixture.rebinding();
    {
        let mut state = fixture.fence.state();
        state.set(2, Control::CpuMax, "150000 100000");
        state.set(3, Control::CpuMax, "max 200000");
        for (node, memory_max, memory_current, tasks_max, tasks_current) in
            [(2, 20, 15, 80, 60), (3, 9, 2, 32, 4)]
        {
            state.set(node, Control::MemoryMax, &(memory_max * GIB));
            state.set(node, Control::MemoryCurrent, &(memory_current * GIB));
            state.set(node, Control::PidsMax, &tasks_max);
            state.set(node, Control::PidsCurrent, &tasks_current);
        }
    }
    let mut session = fixture.start();
    assert_eq!(stop_and_release(&mut session), Ok(Disposition::Released));

    for current in [48, 49] {
        let fixture = Fixture::new();
        fixture.fence.state().set(2, Control::PidsCurrent, &current);
        fixture.assert_refused(Refusal::Tasks);
    }
    let fixture = Fixture::new();
    fixture
        .fence
        .state()
        .set(1, Control::CpuMax, "50000 100000");
    fixture.assert_refused(Refusal::Cpu);
}

#[test]
fn owner_cpu_and_ram_reserves_apply_at_shared_scopes() {
    for online in ["0", "0-2,4-8"] {
        let fixture = Fixture::new();
        fixture.fence.state().snapshot.host.online = cpus(online);
        fixture.assert_refused(Refusal::Cpu);
    }
    let fixture = Fixture::new();
    fixture.fence.state().snapshot.host.owner_eligible = cpus("0-7");
    fixture.assert_refused(Refusal::Cpu);

    let mut fixture = Fixture::new();
    fixture.binding.hierarchy.scopes[2].sharing = Sharing::Owner;
    fixture.rebinding();
    fixture.assert_refused(Refusal::Ram);
    fixture
        .fence
        .state()
        .set(2, Control::MemoryMax, &(22 * GIB));
    fixture.assert_refused(Refusal::Cpu);

    let mut fixture = Fixture::new();
    fixture.binding.peak.external_overhead = None;
    fixture.rebinding();
    fixture.assert_refused(Refusal::Ram);
    fixture.binding.peak.external_overhead = Some(u64::MAX);
    fixture.rebinding();
    fixture.assert_refused(Refusal::Ram);
    fixture.binding.peak.external_overhead = Some(0);
    fixture.rebinding();
    fixture.fence.state().snapshot.host.mem_available_kib = u64::MAX;
    fixture.assert_refused(Refusal::Ram);
}

#[test]
fn unlimited_controls_need_exact_finite_readback_before_placement() {
    for control in [
        Control::CpuMax,
        Control::CpuBurst,
        Control::Cpus,
        Control::MemoryMax,
        Control::SwapMax,
        Control::PidsMax,
    ] {
        let fixture = Fixture::new();
        let mut state = fixture.fence.state();
        for node in 1..=4 {
            state.set(node, Control::CpuMax, "max 200000");
            state.set(node, Control::MemoryMax, "max");
            state.set(node, Control::PidsMax, "max");
        }
        state.bad_readback = Some(control);
        drop(state);
        fixture.assert_refused(Refusal::Control);
    }
}

#[test]
fn materialized_bootstrap_overlap_is_bound_to_exact_local_counters() {
    for proven in [true, false] {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        let mut state = fixture.fence.state();
        let overlap = Counts {
            bytes: 4096,
            tasks: 1,
        };
        for node in [2_u8, 4] {
            state.set(node, Control::MemoryCurrent, &overlap.bytes);
            state.set(node, Control::PidsCurrent, &overlap.tasks);
            state.snapshot.host.accounting[usize::from(node)].materialized =
                Some((overlap, overlap));
        }
        if !proven {
            state.set(4, Control::PidsCurrent, &2);
        }
        drop(state);
        if proven {
            let mut session = fixture.backend.start(authority).expect("bounded overlap");
            assert_eq!(stop_and_release(&mut session), Ok(Disposition::Released));
        } else {
            assert_eq!(
                fixture.backend.start(authority).err(),
                Some(Refusal::Ledger)
            );
            fixture.fence.state().assert_effects(1, 0, 0);
        }
    }
}

#[test]
fn sole_host_slot_counts_pending_and_quarantine_across_issuer_restart() {
    let mut fixture = Fixture::new();
    let authority = fixture.reserve().unwrap();
    let original = fixture.binding.clone();
    fixture.binding.subject.operation = [92; 16];
    fixture.rebinding();
    assert_eq!(fixture.reserve().err(), Some(Refusal::Ledger.into()));
    fixture.binding = original;
    fixture.rebinding();

    fixture.fence.state().handoff = Handoff::Uncertain;
    assert_eq!(
        fixture.backend.start(authority).err(),
        Some(Refusal::CleanupUnconfirmed)
    );
    let state = fixture.fence.state();
    state.assert_effects(1, 0, 0);
    assert_eq!(state.journal, vec![(CHILD, Gate::Exec)]);
    assert_eq!(state.active, Some(fixture.binding.subject.operation));
    drop(state);
    fixture.binding.issuer_epoch = [93; 16];
    fixture.binding.owner_scope = scope(fixture.binding.owner, fixture.binding.issuer_epoch);
    fixture.rebinding();
    assert_eq!(
        fixture.reserve().err(),
        Some(AdmissionError::Replay(Disposition::Pending))
    );
    fixture.binding.subject.operation = [94; 16];
    fixture.rebinding();
    assert_eq!(fixture.reserve().err(), Some(Refusal::Ledger.into()));
}

#[test]
fn idle_source_requires_continuity_and_inclusive_duration() {
    let mut fixture = Fixture::new();
    let authority = fixture.reserve().unwrap();
    let mut state = fixture.fence.state();
    let mut idle = state.snapshot.idle.unwrap();
    idle.continuous_from += Duration::from_nanos(1);
    state.snapshot.idle = Some(idle);
    drop(state);
    assert_eq!(
        fixture.backend.start(authority).err(),
        Some(Refusal::OwnerActive)
    );
    fixture.fence.state().assert_effects(1, 0, 0);

    let mutations: &[fn(&mut Idle)] = &[
        |idle: &mut Idle| idle.owner.uid += 1,
        |idle: &mut Idle| idle.owner.session = [99; 16],
        |idle: &mut Idle| idle.boot = [99; 16],
        |idle: &mut Idle| idle.source = [99; 16],
    ];
    for mutate in mutations {
        let fixture = Fixture::new();
        mutate(fixture.fence.state().snapshot.idle.as_mut().unwrap());
        fixture.assert_refused(Refusal::IdleUnverified);
    }
    let fixture = Fixture::new();
    fixture.fence.state().snapshot.idle = None;
    fixture.assert_refused(Refusal::IdleUnverified);
}

#[test]
fn delayed_installed_observation_expires_at_capture_for_release_and_watchdog() {
    let fixture = Fixture::new();
    let now = fixture.now;
    let sampled = now
        .monotonic
        .checked_sub(Duration::from_millis(4_900))
        .unwrap();
    let mut state = fixture.fence.state();
    let mut idle = state.snapshot.idle.unwrap();
    idle.continuous_from = sampled.checked_sub(IDLE_MIN).unwrap();
    let bounded = idle.bounded_by(sampled);
    assert_eq!(bounded.source_capture.monotonic, sampled);
    assert_eq!(
        bounded.bounded_by(now.monotonic).source_capture.monotonic,
        sampled
    );
    state.snapshot.idle = Some(bounded);
    state.snapshot.stamp = bounded.source_capture;
    drop(state);
    let mut attempt = fixture.reserve().unwrap().0;
    let permit = attempt.check(Check::Exec).unwrap().permit;
    let expiry = sampled + FRESHNESS + Duration::from_nanos(1);
    assert_eq!(permit.watchdog().monotonic, expiry);
    assert!(permit.check(now).is_ok());
    let expired = ClockReading {
        monotonic: expiry,
        ..now
    };
    assert_eq!(permit.authorize(expired).err(), Some(Refusal::Freshness));
}

#[test]
fn capture_age_and_utc_use_independent_clocks_and_source_timestamps() {
    for (stamp, outcome) in [
        (0_i64, None),
        (5_000_000_000_i64, None),
        (5_000_000_001_i64, Some(Refusal::Freshness)),
        (-1_i64, Some(Refusal::Freshness)),
    ] {
        let mut fixture = Fixture::new();
        let mut state = fixture.fence.state();
        state.snapshot.stamp.monotonic = if stamp < 0 {
            fixture.now.monotonic + Duration::from_nanos(1)
        } else {
            fixture
                .now
                .monotonic
                .checked_sub(Duration::from_nanos(u64::try_from(stamp).unwrap()))
                .unwrap()
        };
        drop(state);
        if let Some(reason) = outcome {
            fixture.assert_refused(reason);
        } else {
            let _ = fixture.start();
        }
    }

    for utc in [NOW_UTC - 5001, NOW_UTC + 1, -1] {
        let fixture = Fixture::new();
        fixture.fence.state().snapshot.stamp.utc_ms = Some(utc);
        fixture.assert_refused(Refusal::Freshness);
    }
    let fixture = Fixture::new();
    let mut state = fixture.fence.state();
    let idle = state.snapshot.idle.as_mut().unwrap();
    idle.source_capture.monotonic -= Duration::from_secs(6);
    idle.continuous_from -= Duration::from_secs(6);
    drop(state);
    fixture.assert_refused(Refusal::IdleUnverified);
}

#[test]
fn launch_deadlines_are_exclusive_and_cancel_wins_at_final_fence() {
    for (utc_delta, monotonic_delta, expected) in [
        (60_000, Duration::ZERO, Refusal::Deadline),
        (0, Duration::from_mins(1), Refusal::Deadline),
        (-1, Duration::ZERO, Refusal::Deadline),
    ] {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        let mut state = fixture.fence.state();
        state.now.utc_ms += utc_delta;
        state.now.monotonic += monotonic_delta;
        drop(state);
        assert_eq!(fixture.backend.start(authority).err(), Some(expected));
        fixture.fence.state().assert_effects(1, 0, 0);
    }

    for (handoff, expected) in [
        (Handoff::Stall, Refusal::Freshness),
        (Handoff::Cancelled, Refusal::Cancelled),
        (Handoff::Eof, Refusal::GateClosed),
    ] {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        fixture.fence.state().handoff = handoff;
        assert_eq!(fixture.backend.start(authority).err(), Some(expected));
        fixture.fence.state().assert_effects(1, 0, 0);
    }

    let mut fixture = Fixture::new();
    fixture.binding.validity.phase.utc_ms = NOW_UTC + 1;
    fixture.rebinding();
    let mut session = fixture.start();
    fixture.fence.state().now.utc_ms += 1;
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Deadline));
    fixture.fence.state().assert_effects(1, 1, 0);
}

#[test]
fn cancellation_activity_and_lost_writer_are_rechecked_before_resume() {
    for reason in [Refusal::Cancelled, Refusal::Storage] {
        let mut fixture = Fixture::new();
        let mut session = fixture.start();
        fixture.fence.state().final_fault = Some(reason);
        assert_eq!(LinuxTest::resume(&mut session), Err(reason));
        fixture.fence.state().assert_effects(1, 1, 0);
    }
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    let mut state = fixture.fence.state();
    let mut idle = state.snapshot.idle.unwrap();
    idle.continuous_from = fixture.now.monotonic;
    state.final_idle = Some(idle);
    drop(state);
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::OwnerActive));
    fixture.fence.state().assert_effects(1, 1, 0);

    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    let mut state = fixture.fence.state();
    state.snapshot.idle.as_mut().unwrap().source_capture.utc_ms = Some(NOW_UTC - 1);
    drop(state);
    assert_eq!(
        LinuxTest::resume(&mut session),
        Err(Refusal::IdleUnverified)
    );
    fixture.fence.state().assert_effects(1, 1, 0);
}

#[test]
fn protected_bindings_cannot_be_substituted_after_reserve() {
    let mutations: &[fn(&mut Binding)] = &[
        |b| b.owner.uid += 1,
        |b| b.owner.primary_gid += 1,
        |b| b.owner.peer = SIBLING,
        |b| b.subject.store = SIBLING,
        |b| b.subject.operation = SIBLING,
        |b| b.subject.action = Action::Stop,
        |b| b.subject.phase = SIBLING,
        |b| b.subject.vm = SIBLING,
        |b| b.subject.generation = SIBLING,
        |b| b.subject.boot_nonce = SIBLING,
        |b| b.recipe.digest = [99; 32],
        |b| b.assets.qemu.anchor = file(99),
        |b| b.assets.qemu.held = file(99),
        |b| b.assets.qemu.pin.size += 1,
        |b| b.assets.qemu.pin.sha256 = [99; 32],
        |b| b.assets.qemu.verity = [99; 32],
        |b| b.assets.code = b.assets.seed,
        |b| b.assets.code.verity = [99; 32],
        |b| b.assets.vars = b.assets.disk,
        |b| b.assets.runtime_closure = [99; 32],
        |b| b.claim.id = SIBLING,
        |b| b.claim.workspace_mount = SIBLING,
        |b| b.claim.outer_mount = SIBLING,
        |b| b.claim.writer_epoch = SIBLING,
        |b| b.issuer_epoch = SIBLING,
        |b| b.peak.vcpus -= 1,
        |b| b.peak.tasks += 1,
        |b| b.plan.guest = "/substitute".into(),
        |b| b.hierarchy.mount = SIBLING,
        |b| b.hierarchy.namespace = SIBLING,
        |b| b.hierarchy.scopes[4].directory = file(99),
    ];
    for mutate in mutations {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        mutate(&mut fixture.fence.state().snapshot.binding);
        assert_eq!(
            fixture.backend.start(authority).err(),
            Some(Refusal::Binding)
        );
        fixture.fence.state().assert_effects(1, 0, 0);
    }
}

#[test]
fn rechecks_use_actual_child_and_actual_loaded_assets() {
    let mutations: &[fn(&mut Child)] = &[
        |p| p.identity = SIBLING,
        |p| p.leaf = file(99),
        |p| p.uids[2] = 0,
        |p| p.gids[3] = 0,
        |p| p.kvm_probe_process = SIBLING,
        |p| p.kvm_api = 11,
        |p| p.rights = Rights::Unknown,
    ];
    for mutate in mutations {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        mutate(fixture.fence.state().snapshot.child.as_mut().unwrap());
        assert_eq!(fixture.backend.start(authority).err(), Some(Refusal::Child));
        fixture.fence.state().assert_effects(1, 0, 0);
    }
    for reason in [Refusal::Assets, Refusal::Storage] {
        let mut fixture = Fixture::new();
        let mut session = fixture.start();
        fixture.fence.state().missing_authority = Some((Check::Resume, reason));
        assert_eq!(LinuxTest::resume(&mut session), Err(reason));
        fixture.fence.state().assert_effects(1, 1, 0);
    }
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    fixture
        .fence
        .state()
        .snapshot
        .paused
        .as_mut()
        .unwrap()
        .process = SIBLING;
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Paused));

    let mut fixture = Fixture::new();
    let authority = fixture.reserve().unwrap();
    fixture.fence.state().snapshot.host.child_affinity = Some(cpus("0-2"));
    assert_eq!(fixture.backend.start(authority).err(), Some(Refusal::Cpu));
}

#[test]
fn network_plan_refuses_extra_channels_devices_and_options() {
    for option in [
        "user,id=arxnet0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:1-:1",
        "user,id=arxnet0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:1-cmd:other",
        "user,id=arxnet0,restrict=on,ipv6=on",
        "user,id=arxnet0,restrict=off,ipv6=off",
        "tap,id=arxnet0",
        "bridge,id=arxnet0",
    ] {
        let fixture = Fixture::new();
        let mut state = fixture.fence.state();
        let net = state
            .snapshot
            .argv
            .iter_mut()
            .find(|arg| arg.as_str() == NETWORK)
            .unwrap();
        option.clone_into(net);
        drop(state);
        fixture.assert_refused(Refusal::Network);
    }
    for option in [
        "-nodefaults",
        "-no-user-config",
        "-S",
        "kvm",
        "virtio-net-pci,netdev=arxnet0",
    ] {
        let fixture = Fixture::new();
        fixture
            .fence
            .state()
            .snapshot
            .argv
            .retain(|arg| arg != option);
        fixture.assert_refused(Refusal::Network);
    }
    for extra in [
        ["-nic", "user"],
        ["-device", "e1000"],
        ["-virtfs", "local,path=/host"],
        ["-boot", "n"],
        ["-qmp", "tcp:127.0.0.1:4444"],
    ] {
        let fixture = Fixture::new();
        fixture
            .fence
            .state()
            .snapshot
            .argv
            .extend(extra.map(str::to_owned));
        fixture.assert_refused(Refusal::Network);
    }
    let fixture = Fixture::new();
    fixture.fence.state().snapshot.channels.publication_disabled = false;
    fixture.assert_refused(Refusal::Network);

    let fixture = Fixture::new();
    fixture.fence.state().snapshot.descriptors.push(Descriptor {
        number: 13,
        object: file(99),
    });
    fixture.assert_refused(Refusal::Network);

    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    fixture.fence.state().snapshot.channels.peer = Some(SIBLING);
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Network));
    fixture.fence.state().assert_effects(1, 1, 0);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn pre_reserve_linux_report_is_accepted_and_expiry_preempts_running() {
    let mut fixture = Fixture::new();
    let old = fixture.fence.state().snapshot.network.unwrap();
    let nonce = [4; 16];
    let report = format!("ARXNET4 {} 1111 1 FTLFSSLSS\n", hex::encode(nonce));
    let receipt = crate::vm::linux_installed::issue_probe_receipt(
        old.subject,
        old.issued,
        nonce,
        report.as_bytes(),
        old.witnesses,
    )
    .unwrap();
    fixture.fence.state().snapshot.network = Some(receipt);
    let mut session = fixture.start();
    LinuxTest::resume(&mut session).unwrap();
    fixture
        .fence
        .state()
        .snapshot
        .network
        .as_mut()
        .unwrap()
        .expires
        .utc_ms = NOW_UTC;
    assert_eq!(LinuxTest::ready(&mut session), Err(Refusal::Network));
    assert_eq!(LinuxTest::release(&mut session), Ok(Disposition::Dirty));
    assert_eq!(fixture.fence.state().stopped, 1);
}

#[test]
fn network_receipt_requires_positive_controls_and_guest_attempts() {
    let mutations: &[fn(&mut NetworkReceipt)] = &[
        |r| r.subject.stack = [99; 32],
        |r| r.subject.host_boot = SIBLING,
        |r| r.subject.recipe = [99; 32],
        |r| r.issued.utc_ms = NOW_UTC + 1,
        |r| r.expires.utc_ms = NOW_UTC,
        |r| r.completed_challenge = SIBLING,
        |r| r.guest = GuestNetwork::Incomplete,
        |r| r.witnesses[0].tcp_accepts = 1,
        |r| r.witnesses[1].positive_control = false,
        |r| r.witnesses[2].settled = false,
        |r| r.witnesses[3].udp_receipts = 1,
    ];
    for mutate in mutations {
        let fixture = Fixture::new();
        mutate(fixture.fence.state().snapshot.network.as_mut().unwrap());
        fixture.assert_refused(Refusal::Network);
    }
    let fixture = Fixture::new();
    // The diskless qualifier cannot provide a network receipt or child proof.
    fixture.fence.state().snapshot.network = None;
    fixture.assert_refused(Refusal::Network);
}

#[test]
fn post_go_loss_and_bad_readiness_fail_closed() {
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    fixture.fence.state().snapshot.paused = None;
    assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Paused));
    assert_eq!(LinuxTest::ready(&mut session), Ok(false));
    assert_eq!(LinuxTest::release(&mut session), Ok(Disposition::Dirty));

    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    LinuxTest::resume(&mut session).unwrap();
    let mut old_boot = fixture.binding.subject;
    old_boot.boot_nonce = SIBLING;
    let mut state = fixture.fence.state();
    state.ack = Some(GuestAck {
        subject: old_boot,
        endpoint: ENDPOINTS.guest,
        captured: state.snapshot.stamp,
    });
    drop(state);
    assert_eq!(LinuxTest::ready(&mut session), Err(Refusal::Binding));
    assert_eq!(LinuxTest::release(&mut session), Ok(Disposition::Dirty));
    fixture.fence.state().assert_effects(1, 1, 1);
}

#[test]
fn runtime_idle_loss_withdraws_readiness_and_quiesces() {
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    LinuxTest::resume(&mut session).unwrap();
    fixture.fence.state().snapshot.idle = None;
    assert_eq!(LinuxTest::ready(&mut session), Err(Refusal::IdleUnverified));
    assert_eq!(LinuxTest::release(&mut session), Ok(Disposition::Dirty));
    assert_eq!(fixture.fence.state().stopped, 1);
}

#[test]
fn zombie_populated_leaf_open_endpoint_or_lost_release_commit_keep_charge() {
    let mutations: &[fn(&mut ClosedAttempt)] = &[
        |proof| proof.child = ChildClosure::NeverPlaced,
        |proof| proof.child = ChildClosure::Reaped(SIBLING),
        |proof| proof.empty_leaf = None,
        |proof| proof.closed_endpoints = None,
        |proof| proof.workers_joined = false,
    ];
    for mutate in mutations {
        let mut fixture = Fixture::new();
        let mut session = fixture.start();
        let mut proof = closed_child();
        mutate(&mut proof);
        fixture.fence.state().stop_proof = StopProof::Closed(proof);
        assert_eq!(
            stop_and_release(&mut session),
            Err(Refusal::CleanupUnconfirmed)
        );
        assert_eq!(
            LinuxTest::release(&mut session),
            Err(Refusal::CleanupUnconfirmed)
        );
        let state = fixture.fence.state();
        assert_eq!(state.active, Some(fixture.binding.subject.operation));
        state.assert_effects(1, 1, 0);
    }

    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    fixture.fence.state().commit_fails = true;
    assert_eq!(
        stop_and_release(&mut session),
        Err(Refusal::CleanupUnconfirmed)
    );
    assert_eq!(
        LinuxTest::release(&mut session),
        Err(Refusal::CleanupUnconfirmed)
    );
    assert_eq!(
        fixture.fence.state().active,
        Some(fixture.binding.subject.operation)
    );
}

#[test]
fn loss_after_actual_go_reaps_only_held_child_and_retains_the_charge() {
    let mut fixture = Fixture::new();
    let authority = fixture.reserve().unwrap();
    fixture.fence.state().handoff = Handoff::LostAfterEffect;
    assert_eq!(
        fixture.backend.start(authority).err(),
        Some(Refusal::CleanupUnconfirmed)
    );
    let state = fixture.fence.state();
    state.assert_effects(1, 1, 0);
    assert_eq!(state.stopped, 1);
    assert_eq!(state.active, Some(fixture.binding.subject.operation));
}

#[test]
fn forced_proven_release_is_dirty_and_settled_once() {
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    fixture.fence.state().stop_proof = StopProof::Closed(ClosedAttempt {
        forced: true,
        ..closed_child()
    });
    assert_eq!(stop_and_release(&mut session), Ok(Disposition::Dirty));
    assert_eq!(LinuxTest::release(&mut session), Ok(Disposition::Dirty));
    assert_eq!(fixture.fence.state().active, None);
    assert_eq!(fixture.fence.state().stopped, 1);
}

#[test]
fn hierarchy_walk_bounds_depth_and_sparse_cpu_sets_do_not_expand() {
    let fixture = Fixture::new();
    let h = &fixture.binding.hierarchy;
    assert!(
        Hierarchy::from_held_path(h.boot, h.namespace, h.mount, h.scopes().iter().copied()).is_ok()
    );
    let depth = std::iter::repeat_n(h.scopes()[0], MAX_DEPTH + 10);
    assert_eq!(
        Hierarchy::from_held_path(h.boot, h.namespace, h.mount, depth),
        Err(Refusal::Hierarchy)
    );

    let sparse = cpus("1,10-12,3000000000-4000000000");
    assert_eq!(sparse.count(), Ok(1_000_000_005));
    assert_eq!(
        sparse.intersect(&cpus("0,2-9,13-99")).unwrap().count(),
        Ok(0)
    );
    assert_eq!(
        sparse.intersect(&cpus("10-11,3500000000")).unwrap(),
        cpus("10-11,3500000000")
    );
}

#[test]
fn held_byte_digest_and_independent_verity_refuse_at_the_exec_gate() {
    for fault in [
        AssetFault::ExecutableBytes,
        AssetFault::CodeVerity,
        AssetFault::CodeWritable,
        AssetFault::ExecutableAnchor,
    ] {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        fixture.fence.state().asset_fault = Some(fault);
        assert_eq!(
            fixture.backend.start(authority).err(),
            Some(Refusal::Assets)
        );
        fixture.fence.state().assert_effects(1, 0, 0);
    }
}

#[test]
fn pid_counter_at_or_over_limit_has_zero_growth() {
    for current in [5, 6] {
        let counter = Counter {
            maximum: Some(5),
            current,
        };
        assert_eq!(counter.check(5, 0, 5, 0, Refusal::Tasks), Ok(()));
        assert_eq!(
            counter.check(5, 0, 4, 0, Refusal::Tasks),
            Err(Refusal::Tasks)
        );
    }
}

#[test]
fn authenticated_retry_uses_recorded_disposition_after_phase_expiry_and_idle_loss() {
    let mut fixture = Fixture::new();
    let mut session = fixture.start();
    assert_eq!(stop_and_release(&mut session), Ok(Disposition::Released));
    {
        let mut state = fixture.fence.state();
        state.now.utc_ms = fixture.binding.validity.phase.utc_ms;
        state.now.monotonic = fixture.binding.validity.phase.monotonic;
        state.snapshot.idle = None;
        // Replay must not ask for a fresh launch snapshot.
        state.missing_authority = Some((Check::Reserve, Refusal::Deadline));
    }
    assert_eq!(
        fixture.reserve().err(),
        Some(AdmissionError::Replay(Disposition::Released))
    );

    let mut untrusted = fixture.binding.owner;
    untrusted.peer = SIBLING;
    assert_eq!(
        LinuxTest::reserve(
            fixture.fence.clone(),
            untrusted,
            &fixture.binding.subject,
            VmPolicy::default(),
            |_| panic!("an unauthenticated peer must not prepare an attempt"),
        )
        .err(),
        Some(Refusal::Binding.into())
    );
    fixture.binding.subject.generation = SIBLING;
    assert_eq!(fixture.reserve().err(), Some(Refusal::Binding.into()));
    fixture.fence.state().assert_effects(1, 1, 0);
}

fn advance_host_sample(fixture: &Fixture, host_utc_ms: Option<i64>) {
    let mut state = fixture.fence.state();
    state.now.utc_ms += 1;
    state.now.monotonic += Duration::from_millis(1);
    let now = state.now;
    state.snapshot.idle.as_mut().unwrap().source_capture = Stamp {
        monotonic: now.monotonic,
        utc_ms: Some(now.utc_ms),
    };
    state.snapshot.stamp = Stamp {
        monotonic: now.monotonic,
        utc_ms: host_utc_ms,
    };
}

#[test]
fn fresh_but_regressed_host_utc_prevents_exec() {
    let mut fixture = Fixture::new();
    let authority = fixture.reserve().unwrap();
    advance_host_sample(&fixture, Some(NOW_UTC - 1));
    assert_eq!(
        fixture.backend.start(authority).err(),
        Some(Refusal::Freshness)
    );
    fixture.fence.state().assert_effects(1, 0, 0);
}

#[test]
fn fresh_but_regressed_host_utc_prevents_resume_even_across_a_missing_utc_sample() {
    for exec_utc in [Some(NOW_UTC + 1), None] {
        let mut fixture = Fixture::new();
        let authority = fixture.reserve().unwrap();
        advance_host_sample(&fixture, exec_utc);
        let mut session = fixture
            .backend
            .start(authority)
            .expect("non-regressed exec");
        advance_host_sample(&fixture, Some(NOW_UTC - 1));
        assert_eq!(LinuxTest::resume(&mut session), Err(Refusal::Freshness));
        assert_eq!(LinuxTest::ready(&mut session), Ok(false));
        fixture.fence.state().assert_effects(1, 1, 0);
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) fn qualifier_controls(
    drift: Option<Control>,
    check: impl FnOnce(&mut Fence, &Hierarchy, HostSample, Peak),
) {
    let mut fixture = Fixture::new();
    let host = {
        let mut state = fixture.fence.state();
        state.set(2, Control::PidsMax, "128");
        state.set(4, Control::MemoryMax, "max");
        state.set(4, Control::PidsMax, "max");
        state.bad_readback = drift;
        state.snapshot.host.clone()
    };
    check(
        &mut fixture.fence,
        &fixture.binding.hierarchy,
        host,
        fixture.binding.peak,
    );
    if drift.is_none() {
        let budget = crate::vm::linux_storage::native::installed::derived_budget().unwrap();
        for (control, value) in [
            (Control::MemoryMax, budget.memory),
            (Control::PidsMax, budget.pids),
            (Control::SwapMax, 0),
        ] {
            assert_eq!(
                read_control(&fixture.fence, file(4), control).unwrap(),
                value.to_string()
            );
            let installed = Limits {
                cpus: cpus("0"),
                quota: Rate {
                    quota: PERIOD,
                    period: PERIOD,
                },
                memory: budget.memory,
                tasks: budget.pids,
            };
            installed.verify(&fixture.fence, file(4)).unwrap();
            fixture.fence.state().set(4, control, "max");
            assert!(installed.verify(&fixture.fence, file(4)).is_err());
            fixture.fence.state().set(4, control, &value);
        }
    }
}
