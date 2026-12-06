use super::*;
use super::{
    enrollment::{
        Enrollment, EnrollmentEvidence, EnrollmentPaths, FilesystemType, GoldenRoot, HardBound,
        LiveProvisioning, MetadataPermit, OuterEnrollment,
    },
    preparation::PreparedStorage,
    writer::{ClaimAllocation, ClaimScope, ObjectIdentity, Presence, WriterCustody},
};
use crate::{
    service::application::tests::private_temp,
    store::vm::{
        LiveAccess,
        linux_test::{BootEpoch, BootRequest, ReleaseOwner, ReleaseRoute},
    },
    vm::{
        Action, Admission, BuildAdmission, BuildRequest, Capacity, ClockReading, Completion, Id,
        Operation, RequestId, Status, VmPolicy,
        linux_preparation::{
            Checkpoint, CleanupClaim, DisposalProgress, ObjectIdentity as PreparedIdentity,
            PreparationCleanup, PreparationEffects, PreparationJournal, PreparationKey,
            PreparationLeaf, ReleasedPreparation, dispose_checkpointed,
        },
        linux_storage::{Counters, Directory, DirectoryIdentity, FilesystemScope, HeldDirectories},
        paths::{ArtifactPin, FileIdentity},
        runtime::{FRESHNESS, NativeRefusal},
        template::linux_prepare::{
            PrepareError, TestSlot,
            recovery::{InterruptedSlot, identity, open_directory, recover_interrupted},
            slot_path,
            tests::{Fixture as RunnerAssets, limits, write_overlay},
        },
    },
};
use rusqlite::{OptionalExtension, params};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File},
    io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "tests/installed.rs"]
mod installed;

#[path = "tests/launch.rs"]
mod launch;

const MIB: u64 = 1024 * 1024;
const NOW: i64 = 1_800_000_000_000;
const OWNER: &str = "fixture";
const DISK: DiskClaim = DiskClaim {
    images: MIB,
    metadata: 4096,
    staging: MIB,
};
const WORKSPACE: DirectoryIdentity = DirectoryIdentity {
    mount: 1,
    device: (7, 1),
    inode: 2,
};
const OUTER: DirectoryIdentity = DirectoryIdentity {
    mount: 2,
    device: (8, 1),
    inode: 3,
};

struct Workspace<'a> {
    boot: Cell<Id>,
    bytes: u64,
    outer: Cell<DirectoryIdentity>,
    outer_path: Cell<Option<DirectoryIdentity>>,
    bound: Cell<Option<HardBound>>,
    available_inodes: Cell<u64>,
    reserve: Cell<u64>,
    golden_is_read_only: Cell<bool>,
    identity_reads: Cell<u32>,
    held_metadata_permits: Cell<u32>,
    on_metadata_release: RefCell<Option<Box<dyn FnOnce()>>>,
    during_counters: Cell<Option<&'a dyn Fn()>>,
}

impl HeldDirectories for Workspace<'_> {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        self.identity_reads.set(self.identity_reads.get() + 1);

        Ok(match directory {
            Directory::Workspace => WORKSPACE,
            Directory::Outer => self.outer.get(),
        })
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        if let Some(probe) = self.during_counters.get() {
            probe();
        }
        let bytes = match directory {
            Directory::Workspace => self.bytes,
            Directory::Outer => self.bytes + VmPolicy::default().free_floor,
        };
        Ok(Counters {
            fragment_bytes: 1,
            blocks: bytes,
            blocks_free: bytes,
            blocks_available: match directory {
                Directory::Workspace => bytes,
                Directory::Outer => self.reserve.get(),
            },
            inodes: 16,
            inodes_free: 12,
            inodes_available: self.available_inodes.get(),
            read_only: false,
        })
    }
}

const GOLDEN: DirectoryIdentity = DirectoryIdentity {
    mount: 3,
    device: (9, 1),
    inode: 4,
};
const BOOT: Id = [11; 16];

impl Workspace<'_> {
    fn new() -> Self {
        let bytes = 64 * MIB;
        Self {
            boot: Cell::new(BOOT),
            bytes,
            outer: Cell::new(OUTER),
            outer_path: Cell::new(Some(OUTER)),
            identity_reads: Cell::new(0),
            held_metadata_permits: Cell::new(0),
            on_metadata_release: RefCell::new(None),
            during_counters: Cell::new(None),
            bound: Cell::new(Some(HardBound {
                revision: [12; 16],
                workspace: WORKSPACE,
                outer: OUTER,
                filesystem: FilesystemType::Ext4,
                workspace_uuid: [47; 16],
                outer_metadata_floor: NonZeroU64::new(MIB).unwrap(),
                bytes,
            })),
            available_inodes: Cell::new(12),
            reserve: Cell::new(VmPolicy::default().free_floor + bytes),
            golden_is_read_only: Cell::new(true),
        }
    }

    fn enrollment(&self) -> Enrollment<'static> {
        Enrollment {
            paths: EnrollmentPaths {
                workspace: Path::new("/test"),
                outer: Path::new("/backing"),
                golden: Path::new("/golden"),
            },
            outer: OuterEnrollment {
                fsid: [21; 16],
                tree: 256,
                uuid: [22; 16],
                incarnation: [23; 16],
                mount_root: Path::new("/"),
                mountpoint: Path::new("/"),
                mount_flags: b"rw",
                super_flags: b"rw",
                metadata_profile: 32,
                pending_metadata: 0,
            },
            boot: self.boot.get(),
            bound: self.bound.get().unwrap(),
            golden: GOLDEN,
            golden_pins: [1, 2].map(|tag| ArtifactPin {
                size: 1,
                sha256: [tag; 32],
            }),
            authority_revision: [24; 16],
            scope: FilesystemScope {
                workspace: WORKSPACE,
                outer: OUTER,
                filesystem_bytes: NonZeroU64::new(self.bytes).unwrap(),
                workspace_inode_floor: NonZeroU64::new(8).unwrap(),
            },
        }
    }
}

struct FixtureMetadataPermit<'a> {
    held: &'a Cell<u32>,
    on_release: &'a RefCell<Option<Box<dyn FnOnce()>>>,
}

impl MetadataPermit for FixtureMetadataPermit<'_> {
    fn check(&self) -> Result<(), NativeRefusal> {
        assert!(self.held.get() > 0);
        Ok(())
    }
}

impl Drop for FixtureMetadataPermit<'_> {
    fn drop(&mut self) {
        if let Some(observe) = self.on_release.take() {
            observe();
        }
        self.held.set(self.held.get() - 1);
    }
}

impl EnrollmentEvidence for Workspace<'_> {
    fn verify_golden_pair(
        &self,
        _: PairSlots,
        _: [ArtifactEvidence; 2],
    ) -> Result<(), NativeRefusal> {
        Ok(())
    }

    fn provisioning(&self) -> Result<LiveProvisioning, NativeRefusal> {
        Ok(LiveProvisioning {
            boot: self.boot.get(),
            hard_bound: self.bound.get(),
        })
    }

    fn hold_metadata(&self, _: u64) -> Result<Box<dyn MetadataPermit + '_>, NativeRefusal> {
        let held = &self.held_metadata_permits;
        held.set(held.get() + 1);
        Ok(Box::new(FixtureMetadataPermit {
            held,
            on_release: &self.on_metadata_release,
        }))
    }

    fn resolve(&self, directory: Directory, _: &Path) -> Result<DirectoryIdentity, NativeRefusal> {
        match directory {
            Directory::Workspace => Ok(WORKSPACE),
            Directory::Outer => self
                .outer_path
                .get()
                .ok_or(NativeRefusal::DiskCeilingUnverified),
        }
    }

    fn golden(&self, _: &Path) -> Result<GoldenRoot, NativeRefusal> {
        Ok(GoldenRoot {
            identity: GOLDEN,
            read_only: self.golden_is_read_only.get(),
        })
    }
}

const OWNED: ObjectIdentity = ObjectIdentity([13; 16]);
const SUBSTITUTED: ObjectIdentity = ObjectIdentity([14; 16]);

#[derive(Default)]
struct Custody {
    held: Cell<bool>,
    fault_flags: Cell<u8>,
    creates: Cell<u32>,
    writes: Cell<u32>,
    releases: Cell<u32>,
    hidden_objects: Cell<u64>,
    hidden_bytes: Cell<u64>,
    preparation: RefCell<Vec<Checkpoint>>,
    released_boot: Cell<Option<BootEpoch>>,
    preparation_root: Option<PathBuf>,
    after_pin: RefCell<Option<(TestClock, ClockReading)>>,
    slot: RefCell<Option<(Allocation, ObjectIdentity, Vec<u8>)>>,
}

#[derive(Clone, Copy)]
enum FixtureFault {
    Lost = 1,
    Publish = 2,
    Reboot = 4,
    Write = 8,
    ParentSync = 16,
    Observer = 32,
}

impl Custody {
    fn enabled(&self, fault: FixtureFault) -> bool {
        self.fault_flags.get() & (fault as u8) != 0
    }

    fn set_fault(&self, fault: FixtureFault, active: bool) {
        let current = self.fault_flags.get();
        let bit = fault as u8;
        self.fault_flags.set(if active {
            current | bit
        } else {
            current & !bit
        });
    }
}

const FIXTURE_REFUSED: Denied = Denied(Refusal::CleanupUnconfirmed);

impl Custody {
    fn preparation_usage(&self, allocation: Allocation) -> Result<(u64, u64), Denied> {
        let Some(root) = self.preparation_root.as_deref() else {
            let count = self
                .preparation
                .borrow()
                .iter()
                .filter(|entry| !matches!(entry, Checkpoint::Root(_)))
                .count();
            return Ok((u64::try_from(count).unwrap(), 0));
        };
        let slot = slot_path(root, allocation.generation).map_err(|_| FIXTURE_REFUSED)?;
        let mut entries = match fs::read_dir(slot) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(_) => return Err(FIXTURE_REFUSED),
        };
        entries.try_fold((1_u64, 0_u64), |(count, bytes), entry| {
            let meta = entry
                .and_then(|item| item.metadata())
                .map_err(|_| FIXTURE_REFUSED)?;
            Ok((count + 1, bytes + meta.len()))
        })
    }
}

struct Guard<'a> {
    custody: &'a Custody,
    binding: [u8; 32],
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.custody.held.set(false);
    }
}

impl<'a> WriterCustody for &'a Custody {
    type Guard = Guard<'a>;

    fn acquire(
        &self,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
    ) -> Result<Self::Guard, Denied> {
        assert_eq!(workspace, WORKSPACE);
        if self.held.replace(true) {
            return Err(Denied(Refusal::Busy));
        }
        Ok(Guard {
            custody: self,
            binding,
        })
    }
}

struct AnonymousDisk;

impl StorageEffects for Guard<'_> {
    fn check(&self, binding: [u8; 32]) -> Result<(), Denied> {
        if binding != self.binding
            || !self.custody.held.get()
            || self.custody.enabled(FixtureFault::Lost)
        {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        Ok(())
    }

    type Staged = AnonymousDisk;

    fn stage_empty(&mut self, _: ClaimScope) -> Result<(Self::Staged, ObjectIdentity), Denied> {
        self.check(self.binding)?;
        self.custody.creates.set(self.custody.creates.get() + 1);
        Ok((AnonymousDisk, OWNED))
    }

    fn publish(
        &mut self,
        allocation: Allocation,
        _: ClaimScope,
        _: Self::Staged,
        identity: ObjectIdentity,
    ) -> Result<(), Denied> {
        self.check(self.binding)?;
        let mut slot = self.custody.slot.borrow_mut();
        if slot.is_some() || identity != OWNED {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        *slot = Some((allocation, identity, Vec::new()));
        if self.custody.enabled(FixtureFault::Publish) {
            return Err(Denied(Refusal::Disk));
        }
        Ok(())
    }

    fn write(
        &mut self,
        allocation: Allocation,
        _: ClaimScope,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<(), Denied> {
        self.check(self.binding)?;
        let mut slot = self.custody.slot.borrow_mut();
        let Some((found, file, content)) = slot.as_mut() else {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        };
        if *found != allocation || *file != identity {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        self.custody.writes.set(self.custody.writes.get() + 1);
        if self.custody.enabled(FixtureFault::Write) {
            content.extend_from_slice(&data[..1]);
            return Err(Denied(Refusal::Disk));
        }
        content.extend_from_slice(data);
        Ok(())
    }

    fn check_admission(&self) -> Result<(), Denied> {
        self.check(self.binding)
    }

    fn bind_reservation(&self, _: WriterEpoch, _: Allocation) -> Result<(), Denied> {
        self.check(self.binding)
    }

    fn check_empty_plan(&self, _: ClaimScope) -> Result<(), Denied> {
        self.check(self.binding)
    }

    fn verify_previous_boot_recovery(&self, _: Id) -> Result<(), Denied> {
        if !self.custody.enabled(FixtureFault::Reboot) {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        self.check(self.binding)
    }

    fn presence(&self, allocation: Allocation, _: ClaimScope) -> Result<Presence, Denied> {
        self.check(self.binding)?;
        Ok(match self.custody.slot.borrow().as_ref() {
            None => Presence::Absent,
            Some((found, identity, _)) if *found == allocation => Presence::Owned(*identity),
            Some(_) => Presence::Foreign,
        })
    }

    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied> {
        Ok(ClaimScope {
            id: allocation.operation,
            gid: u32::try_from(allocation.activity).unwrap(),
            anchor: allocation.generation,
            baseline_objects: 1,
            baseline_bytes: 4096,
        })
    }

    fn check_scope(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.check(self.binding)?;
        assert_eq!(scope, self.select_scope(allocation)?);
        Ok(())
    }

    fn check_released(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.check_scope(allocation, scope)
    }

    fn observe_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied> {
        self.check_scope(allocation, scope)?;
        if self.custody.enabled(FixtureFault::Observer) {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        let slot = self.custody.slot.borrow();
        let named = slot.as_ref().filter(|(found, _, _)| *found == allocation);
        let (prepared, prepared_bytes) = self.custody.preparation_usage(allocation)?;
        let raw = ClaimAllocation {
            live_objects: scope.baseline_objects
                + prepared
                + u64::from(named.is_some())
                + self.custody.hidden_objects.get(),
            charged_bytes: scope.baseline_bytes
                + prepared_bytes
                + self.custody.hidden_bytes.get()
                + named.map_or(0, |(_, _, bytes)| u64::try_from(bytes.len()).unwrap()),
        };
        Ok(raw.excluding(scope).unwrap())
    }

    fn remove(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        _: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        if self.presence(allocation, scope)? != Presence::Owned(expected) {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        *self.custody.slot.borrow_mut() = None;
        self.custody.releases.set(self.custody.releases.get() + 1);
        Ok(())
    }

    fn verify_disposal_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        _: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)
    }

    fn sync_parent(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        if self.custody.enabled(FixtureFault::ParentSync) {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        Ok(())
    }
}

impl PreparedStorage for Guard<'_> {
    fn inspect_prepared(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        checkpoint: Checkpoint,
        _: preparation::PreparationPhase,
    ) -> Result<Id, Denied> {
        self.check_scope(allocation, scope)?;
        let identity = match checkpoint {
            Checkpoint::Root(id) | Checkpoint::Slot(id) | Checkpoint::Leaf(_, id) => id,
        };
        if let Some(root) = self.custody.preparation_root.as_deref() {
            let slot = slot_path(root, allocation.generation).map_err(|_| FIXTURE_REFUSED)?;
            let file = match checkpoint {
                Checkpoint::Root(_) => open_directory(root).map_err(|_| FIXTURE_REFUSED)?,
                Checkpoint::Slot(_) => open_directory(&slot).map_err(|_| FIXTURE_REFUSED)?,
                Checkpoint::Leaf(role, _) => {
                    File::open(slot.join(role.name())).map_err(|_| FIXTURE_REFUSED)?
                }
            };
            return (crate::vm::template::linux_prepare::recovery::identity(&file)
                .map_err(|_| FIXTURE_REFUSED)?
                == identity)
                .then_some(identity.file)
                .ok_or(FIXTURE_REFUSED);
        }
        self.custody
            .preparation
            .borrow()
            .contains(&checkpoint)
            .then_some(identity.file)
            .ok_or(Denied(Refusal::CleanupUnconfirmed))
    }

    fn check_preparation_usage(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        _: &[(Checkpoint, Id)],
        _: preparation::PreparationPhase,
    ) -> Result<(), Denied> {
        self.check_scope(allocation, scope)
    }

    fn verify_prepared_artifact(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        role: PreparationLeaf,
        evidence: ArtifactEvidence,
    ) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        if let Some(root) = self.custody.preparation_root.as_deref() {
            let slot = slot_path(root, allocation.generation).map_err(|_| FIXTURE_REFUSED)?;
            let file = File::open(slot.join(role.name())).map_err(|_| FIXTURE_REFUSED)?;
            let actual = identity(&file).map_err(|_| FIXTURE_REFUSED)?;
            let expected = evidence.identity;
            if actual.volume == expected.volume
                && actual.file == expected.file
                && evidence
                    .pin
                    .verify(file, evidence.pin.size)
                    .map_err(|_| FIXTURE_REFUSED)?
            {
                if let Some((clock, reading)) = self.custody.after_pin.borrow_mut().take() {
                    *clock.0.lock().unwrap() = reading;
                }
                return Ok(());
            }
            return Err(FIXTURE_REFUSED);
        }
        if self.custody.preparation.borrow().iter().any(|checkpoint| {
            matches!(checkpoint, Checkpoint::Leaf(found, identity)
                if *found == role && identity.file == evidence.identity.file
                    && identity.volume == evidence.identity.volume)
        }) {
            Ok(())
        } else {
            Err(Denied(Refusal::CleanupUnconfirmed))
        }
    }

    fn verify_release_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.check_scope(allocation, scope)?;
        if self.custody.released_boot.get() != owner.boot {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        Ok(())
    }

    fn sync_preparation_absence(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        if let Some(root) = self.custody.preparation_root.as_deref() {
            let slot = slot_path(root, allocation.generation).map_err(|_| FIXTURE_REFUSED)?;
            return match fs::symlink_metadata(slot) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.sync_parent(allocation, scope)
                }
                _ => Err(FIXTURE_REFUSED),
            };
        }
        if self
            .custody
            .preparation
            .borrow()
            .iter()
            .any(|item| !matches!(item, Checkpoint::Root(_)))
        {
            return Err(Denied(Refusal::CleanupUnconfirmed));
        }
        self.sync_parent(allocation, scope)
    }
}

#[derive(Clone)]
struct TestClock(Arc<Mutex<ClockReading>>);

impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

const HOST: HostObservation = HostObservation {
    owner_idle: Some(true),
    logical_cpus: Some(8),
    available_ram: Some(32 * 1024 * MIB),
    capacity: None,
};
const RESOURCES: Resources = Resources {
    vcpus: 1,
    guest_ram: 512 * MIB,
    overhead_ram: 128 * MIB,
};

fn key(nonce: u8) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{nonce:016x}")).unwrap()
}

fn seal_fixture(controller: &VmController<TestClock>) -> (Id, PairSlots, [ArtifactEvidence; 2]) {
    seal_with_pair(controller, |_| [1, 2].map(fixture_artifact))
}

fn seal_with_pair(
    controller: &VmController<TestClock>,
    produce_pair: impl FnOnce(PairSlots) -> [ArtifactEvidence; 2],
) -> (Id, PairSlots, [ArtifactEvidence; 2]) {
    let build = BuildRequest {
        principal: OWNER,
        key: key(0),
        recipe: "e03a3012c18d20b8691490b580ab41e9",
        digest: [10; 32],
        retained: DiskClaim { staging: 0, ..DISK },
        transient: DISK,
    };
    let BuildAdmission::Fresh(slots, worker, _) = controller
        .admit_build(
            build,
            HostObservation {
                capacity: Some(crate::vm::Capacity {
                    managed_bytes: 0,
                    free_bytes: 100 * 1024 * MIB,
                }),
                ..HOST
            },
            RESOURCES,
            |_, _| unreachable!(),
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh fixture build");
    };
    let staged = [
        slots.pair.disk,
        slots.pair.vars,
        slots.seed,
        slots.verification.disk,
        slots.verification.vars,
    ];
    let [disk, vars] = produce_pair(slots.pair);
    let [seed, check_disk, check_vars] = [3, 4, 5].map(fixture_artifact);
    let evidence = [disk, vars, seed, check_disk, check_vars];
    let entries: Vec<_> = staged
        .into_iter()
        .zip(evidence)
        .flat_map(|(slot, proof)| [(slot, None), (slot, Some(proof))])
        .collect();
    controller
        .build_evidence(&worker, slots.id, &entries)
        .unwrap();
    let pair = [evidence[0], evidence[1]];
    assert_eq!(
        controller
            .finish_build(&worker, *slots, build, pair)
            .unwrap(),
        Status::Succeeded
    );
    (slots.id, slots.pair, pair)
}

fn fixture_artifact(tag: u8) -> ArtifactEvidence {
    ArtifactEvidence {
        identity: FileIdentity {
            volume: 1,
            file: [tag; 16],
        },
        directory: [6; 16],
        pin: ArtifactPin {
            size: 1,
            sha256: [tag; 32],
        },
    }
}

#[test]
fn linked_claim_keeps_its_exact_charge_when_the_held_storage_check_fails() {
    let root = private_temp();
    let start = ClockReading {
        utc_ms: NOW,
        monotonic: Instant::now(),
    };
    let policy = VmPolicy::default();
    let clock = TestClock(Arc::new(Mutex::new(start)));
    let controller = VmController::open(root.path(), policy, clock.clone()).unwrap();
    let (template, golden, evidence) = seal_fixture(&controller);
    let request = |nonce| Request {
        principal: OWNER,
        request_id: key(nonce),
        vm: [0; 16],
        operation: Operation::Clone {
            template,
            lease_seconds: None,
        },
        disk: DISK,
    };
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    let ledger_locked = || {
        assert!(matches!(
            controller.compose_store().try_live_connection(),
            Err(LiveAccess::Contended)
        ));
    };
    let reserve = |nonce| {
        writer
            .reserve_clone(
                &controller,
                request(nonce),
                HOST,
                RESOURCES,
                golden,
                evidence,
            )
            .unwrap()
    };
    let late = ClockReading {
        monotonic: start.monotonic + FRESHNESS + Duration::from_nanos(1),
        ..start
    };
    let expire_during_check = || {
        ledger_locked();
        *clock.0.lock().unwrap() = late;
    };
    workspace.during_counters.set(Some(&expire_during_check));
    assert!(matches!(reserve(1), Err(Refusal::UnknownHost)));
    *clock.0.lock().unwrap() = start;
    workspace.during_counters.set(Some(&ledger_locked));

    let StorageAdmission::Fresh(mut reserved) = reserve(1).unwrap() else {
        panic!("expected fresh clone reservation");
    };
    assert_eq!(reserved.check_before_effect(&writer).unwrap(), Ok(()));

    assert_claim_binding(&mut reserved, &writer);

    workspace.during_counters.set(Some(&expire_during_check));
    assert_eq!(
        reserved.check_before_effect(&writer).unwrap(),
        Err(Refusal::DiskCeilingUnverified)
    );
    *clock.0.lock().unwrap() = start;
    workspace.during_counters.set(None);
    workspace
        .outer_path
        .set(Some(DirectoryIdentity { mount: 4, ..OUTER }));
    assert_eq!(
        reserved.check_before_effect(&writer).unwrap(),
        Err(Refusal::DiskCeilingUnverified)
    );
    workspace.outer_path.set(Some(OUTER));
    assert_eq!(
        reserved.check_before_effect(&writer).unwrap(),
        Err(Refusal::CleanupUnconfirmed)
    );
    let before_replay = workspace.identity_reads.get();
    let operation = reserved.operation;
    let slots = reserved.slots;
    assert!(matches!(reserve(1), Ok(StorageAdmission::Existing(prior)) if prior == operation));
    assert_eq!(workspace.identity_reads.get(), before_replay);

    let vm = controller
        .operation_status(OWNER, operation.id)
        .unwrap()
        .unwrap()
        .vm
        .unwrap();
    drop(reserved);
    workspace.during_counters.set(None);
    drop(writer);
    drop(controller);
    let controller = VmController::open(root.path(), policy, clock).unwrap();
    assert_recovered_claim(&controller, operation, vm, slots);
}

fn assert_claim_binding(
    reserved: &mut ReservedClone<'_, TestClock>,
    writer: &StorageWriter<'_, impl StorageEffects>,
) {
    let slots = reserved.slots;
    reserved.slots.disk.key = reserved.slots.vars.key;
    assert_eq!(
        reserved.check_before_effect(writer).unwrap(),
        Err(Refusal::CleanupUnconfirmed)
    );
    reserved.slots = slots;

    reserved.disk.staging = 0;
    assert_eq!(
        reserved.check_before_effect(writer).unwrap(),
        Err(Refusal::CleanupUnconfirmed)
    );
    reserved.disk = DISK;
}

fn assert_recovered_claim(
    controller: &VmController<TestClock>,
    operation: OperationRef,
    vm: Id,
    slots: PairSlots,
) {
    let receipt = controller
        .operation_status(OWNER, operation.id)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.vm, Some(vm));
    assert_eq!(receipt.state, Status::Interrupted);
    controller
        .compose_store()
        .read_only(|db| {
            let charge: (Id, i64, u64, u64) = db.query_row(
                "SELECT vm, activity_id, persistent, staging FROM vm_disk_claims",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            assert_eq!(
                charge,
                (
                    vm,
                    operation.receipt.activity_id,
                    DISK.persistent().unwrap(),
                    DISK.staging
                )
            );
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM vm_disk_claims", [])?,
                1
            );
            assert_eq!(crate::store::vm::count(
            db,
            "SELECT count(*) FROM vm_generations g JOIN vm_artifacts a ON a.generation_id=g.id
                 WHERE g.id=?1 AND g.vm_id=?2 AND g.active=0
                   AND a.state='quarantined' AND a.file_id IS NULL
               AND ((a.role='disk' AND a.object_key=?3) OR (a.role='vars' AND a.object_key=?4))",
            params![slots.disk.generation, vm, slots.disk.key, slots.vars.key],
        )?, 2);
            Ok(())
        })
        .unwrap();
}

#[test]
fn enrollment_requires_matching_live_bound_paths_and_headroom() {
    let workspace = Workspace::new();
    let mut enrollment = workspace.enrollment();
    let now = Instant::now();
    let check =
        |binding: &Enrollment<'_>| binding.capacity(&workspace, VmPolicy::default(), 0, || now);
    let denied = NativeRefusal::DiskCeilingUnverified;
    assert!(check(&enrollment).is_ok());

    workspace.bound.set(None);
    assert!(matches!(check(&enrollment), Err(reason) if reason == denied));
    workspace.bound.set(Some(HardBound {
        filesystem: FilesystemType::Xfs,
        ..enrollment.bound
    }));
    assert!(check(&enrollment).is_err());
    workspace.bound.set(Some(HardBound {
        bytes: workspace.bytes - 1,
        ..enrollment.bound
    }));
    assert!(check(&enrollment).is_err());
    let changed_uuid = HardBound {
        workspace_uuid: [48; 16],
        ..enrollment.bound
    };
    workspace.bound.set(Some(changed_uuid));
    assert!(check(&enrollment).is_err());
    let changed_enrollment = workspace.enrollment();
    assert_ne!(
        enrollment.journal_binding(),
        changed_enrollment.journal_binding()
    );
    workspace.bound.set(Some(enrollment.bound));

    workspace.reserve.set(VmPolicy::default().free_floor - 1);
    assert!(check(&enrollment).is_err());
    workspace.reserve.set(VmPolicy::default().free_floor);
    assert!(check(&enrollment).is_ok());
    workspace.available_inodes.set(7);
    assert!(check(&enrollment).is_err());
    workspace.available_inodes.set(8);

    workspace.outer_path.set(None);
    assert!(check(&enrollment).is_err());
    workspace
        .outer_path
        .set(Some(DirectoryIdentity { mount: 4, ..OUTER }));
    assert!(check(&enrollment).is_err());
    workspace.outer_path.set(Some(OUTER));
    workspace.golden_is_read_only.set(false);
    assert!(check(&enrollment).is_err());
    workspace.golden_is_read_only.set(true);

    for path in ["/test", "/test/nested", "/test/../golden", "/golden//child"] {
        enrollment.paths.golden = Path::new(path);
        assert!(check(&enrollment).is_err(), "{path}");
    }
    enrollment.paths.golden = Path::new("/golden");
    assert!(check(&enrollment).is_ok());
}

#[test]
fn writer_contention_stale_epoch_and_drift_refuse_effects() {
    let root = private_temp();
    let store = crate::store::vm::VmStore::open(root.path(), NOW).unwrap();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let acquire = || StorageWriter::acquire(&store, &enrollment, &workspace, &&custody);
    let first = acquire().unwrap();
    assert_eq!(
        acquire().err().unwrap().downcast_ref::<Denied>().unwrap().0,
        Refusal::Busy
    );
    let stale = first.epoch();
    drop(first);

    let second = acquire().unwrap();
    assert_ne!(second.epoch(), stale);
    assert!(second.check(stale).is_err());
    assert!(second.check(second.epoch()).is_ok());
    workspace
        .outer_path
        .set(Some(DirectoryIdentity { mount: 4, ..OUTER }));
    assert!(second.check(second.epoch()).is_err());
    workspace.outer_path.set(Some(OUTER));
    assert!(second.check(second.epoch()).is_err());
    assert_eq!(custody.creates.get(), 0);
    assert_eq!(custody.writes.get(), 0);
    drop(second);

    let mut revision = workspace.enrollment();
    revision.boot = [60; 16];
    assert!(StorageWriter::acquire(&store, &revision, &workspace, &&custody).is_err());
    let third = acquire().unwrap();
    assert!(third.check(third.epoch()).is_ok());
}

fn clone_request(nonce: u8, template: Id) -> Request<'static> {
    Request {
        principal: OWNER,
        request_id: key(nonce),
        vm: [0; 16],
        operation: Operation::Clone {
            template,
            lease_seconds: None,
        },
        disk: DISK,
    }
}

fn tracked_clone<'a>(
    controller: &'a VmController<TestClock>,
    writer: &StorageWriter<'_, impl StorageEffects>,
) -> Box<ReservedClone<'a, TestClock>> {
    let (template, golden, proof) = seal_fixture(controller);
    let StorageAdmission::Fresh(clone) = writer
        .reserve_clone(
            controller,
            clone_request(1, template),
            HOST,
            RESOURCES,
            golden,
            proof,
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh linked clone");
    };
    clone
}

fn controller_clock() -> TestClock {
    TestClock(Arc::new(Mutex::new(ClockReading {
        utc_ms: NOW,
        monotonic: Instant::now(),
    })))
}

fn ledger_bytes(controller: &VmController<TestClock>) -> u64 {
    controller
        .compose_store()
        .read_only(|db| crate::store::vm::disk_bytes(db))
        .unwrap()
        .unwrap()
}

fn assert_generation_held(controller: &VmController<TestClock>, allocation: Allocation) {
    assert!(
        controller
            .compose_store()
            .transact(|db| {
                assert_eq!(
                    db.execute(
                        "DELETE FROM vm_artifacts WHERE generation_id=?1",
                        [allocation.generation],
                    )?,
                    2
                );
                db.execute(
                    "DELETE FROM vm_generations WHERE id=?1",
                    [allocation.generation],
                )?;
                Ok(())
            })
            .is_err(),
        "the shared ledger must retain an unsettled generation"
    );
}

fn assert_relocated_allocation_held(
    writer: &mut StorageWriter<'_, Guard<'_>>,
    custody: &Custody,
    allocation: Allocation,
    charge: u64,
) {
    // Model unexplained absence even when the domain reports no live objects.
    let relocated = custody.slot.borrow_mut().take();
    assert!(writer.recover(allocation, NOW).is_err());
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    assert_eq!(custody.releases.get(), 0);
    *custody.slot.borrow_mut() = relocated;
}

#[test]
fn interrupted_write_remains_charged_and_only_proven_release_settles() {
    let root = private_temp();
    let clock = controller_clock();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let policy = VmPolicy::default();
    let controller = VmController::open(root.path(), policy, clock.clone()).unwrap();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    let clone = tracked_clone(&controller, &writer);
    let before = ledger_bytes(&controller);
    custody.set_fault(FixtureFault::Write, true);
    assert!(clone.allocate_disk(&mut writer, b"partial").is_err());
    let allocation = clone.allocation();
    let old_epoch = writer.epoch();
    let charge = DISK.total().unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    assert_eq!(custody.slot.borrow().as_ref().unwrap().2, b"p");
    controller
        .compose_store()
        .transact(|db| {
            let status = crate::store::vm::settle_operation(
                db,
                clone.worker.activity_id(),
                NOW,
                crate::vm::Completion::Failed,
            )?;
            assert_eq!(status, Status::Interrupted);
            Ok(())
        })
        .unwrap();
    assert_eq!(ledger_bytes(&controller), before);
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    drop(clone);
    drop(writer);
    drop(controller);

    let controller = VmController::open(root.path(), policy, clock.clone()).unwrap();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    assert_eq!(writer.outstanding().unwrap(), Some(allocation));
    assert_generation_held(&controller, allocation);
    assert!(writer.check(old_epoch).is_err());

    assert_relocated_allocation_held(&mut writer, &custody, allocation, charge);

    let foreign = Allocation {
        key: [44; 16],
        ..allocation
    };
    assert!(writer.recover(foreign, NOW).is_err());
    *custody.slot.borrow_mut() = Some((allocation, SUBSTITUTED, b"foreign".to_vec()));
    assert!(writer.recover(allocation, NOW).is_err());
    assert_eq!(custody.slot.borrow().as_ref().unwrap().2, b"foreign");
    assert_eq!(custody.releases.get(), 0);
    assert_eq!(writer.charged_bytes().unwrap(), charge);

    *custody.slot.borrow_mut() = Some((allocation, OWNED, b"p".to_vec()));
    custody.hidden_objects.set(1);
    assert!(writer.recover(allocation, NOW).is_err());
    custody.hidden_objects.set(0);
    custody.set_fault(FixtureFault::Observer, true);
    assert!(writer.recover(allocation, NOW).is_err());
    custody.set_fault(FixtureFault::Observer, false);
    assert_eq!(custody.releases.get(), 0);
    custody.set_fault(FixtureFault::ParentSync, true);
    assert!(writer.recover(allocation, NOW).is_err());
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    assert_eq!(custody.releases.get(), 1);

    drop(writer);
    drop(controller);
    let controller = VmController::open(root.path(), policy, clock).unwrap();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    assert_interrupted_unlink_retry(
        &controller,
        &mut writer,
        &workspace,
        &custody,
        allocation,
        before,
        charge,
    );
}

fn assert_interrupted_unlink_retry(
    controller: &VmController<TestClock>,
    writer: &mut StorageWriter<'_, Guard<'_>>,
    workspace: &Workspace<'_>,
    custody: &Custody,
    allocation: Allocation,
    before: u64,
    charge: u64,
) {
    assert_eq!(writer.outstanding().unwrap(), Some(allocation));
    assert_eq!(writer.charged_bytes().unwrap(), charge);

    // A durable absence check allows a retry after an interrupted unlink,
    // even when capacity headroom is gone.
    workspace.reserve.set(0);
    custody.set_fault(FixtureFault::ParentSync, false);
    custody.hidden_objects.set(1);
    assert!(writer.recover(allocation, NOW).is_err());
    custody.hidden_objects.set(0);
    custody.hidden_bytes.set(1);
    assert!(writer.recover(allocation, NOW).is_err());
    custody.hidden_bytes.set(0);
    writer.recover(allocation, NOW).unwrap();
    writer.recover(allocation, NOW).unwrap();
    assert_eq!(custody.releases.get(), 1);
    assert_eq!(writer.charged_bytes().unwrap(), 0);
    assert_eq!(ledger_bytes(controller), before - charge);
    assert!(writer.outstanding().unwrap().is_none());
    assert_eq!(custody.writes.get(), 1);
}

#[test]
fn pending_create_without_identity_can_settle_only_proven_absence() {
    let root = private_temp();
    let clock = controller_clock();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let policy = VmPolicy::default();
    let controller = VmController::open(root.path(), policy, clock.clone()).unwrap();
    let writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    let clone = tracked_clone(&controller, &writer);
    let allocation = clone.allocation();
    let charge = DISK.total().unwrap();
    writer.plan(writer.epoch(), allocation, charge).unwrap();
    drop(clone);
    drop(writer);
    drop(controller);

    let controller = VmController::open(root.path(), policy, clock).unwrap();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    *custody.slot.borrow_mut() = Some((allocation, OWNED, b"unknown".to_vec()));
    assert!(writer.recover(allocation, NOW).is_err());
    assert_eq!(writer.charged_bytes().unwrap(), charge);
    assert_eq!(custody.slot.borrow().as_ref().unwrap().2, b"unknown");

    // Simulate operator reconciliation removing the unidentified object.
    *custody.slot.borrow_mut() = None;
    custody.hidden_objects.set(1);
    assert!(writer.recover(allocation, NOW).is_err());
    custody.hidden_objects.set(0);
    writer.recover(allocation, NOW).unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), 0);
    assert_eq!(custody.releases.get(), 0);
}

#[test]
fn controller_revocation_after_anonymous_create_prevents_publication() {
    let root = private_temp();
    let controller =
        VmController::open(root.path(), VmPolicy::default(), controller_clock()).unwrap();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    let clone = tracked_clone(&controller, &writer);
    let allocation = clone.allocation();
    writer
        .plan(clone.epoch, allocation, DISK.total().unwrap())
        .unwrap();

    let (staged, identity) = clone
        .run_effect(&mut writer, 1, |writer, db| {
            assert!(matches!(
                controller.compose_store().try_live_connection(),
                Err(LiveAccess::Contended)
            ));
            writer.stage(db, clone.epoch, allocation)
        })
        .unwrap();
    writer.identify(clone.epoch, allocation, identity).unwrap();
    assert_eq!(clone.check_before_effect(&writer).unwrap(), Ok(()));
    controller.close_admission().unwrap();
    let denied = clone
        .run_effect(&mut writer, 0, |writer, db| {
            writer.publish(db, clone.epoch, allocation, staged, identity)
        })
        .unwrap_err();
    assert_eq!(
        denied.downcast_ref::<Denied>().unwrap().0,
        Refusal::Shutdown
    );
    assert!(custody.slot.borrow().is_none());
    assert_eq!(custody.writes.get(), 0);
    writer.recover(allocation, NOW).unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), 0);
}

#[test]
fn interruption_after_link_keeps_an_attributable_identity_before_the_active_commit() {
    let root = private_temp();
    let clock = controller_clock();
    let controller = VmController::open(root.path(), VmPolicy::default(), clock.clone()).unwrap();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let mut writer = StorageWriter::acquire(
        controller.compose_store(),
        &enrollment,
        &workspace,
        &&custody,
    )
    .unwrap();
    let clone = tracked_clone(&controller, &writer);
    let allocation = clone.allocation();
    custody.set_fault(FixtureFault::Publish, true);
    assert!(clone.allocate_disk(&mut writer, b"blocked").is_err());
    assert!(
        custody
            .slot
            .borrow()
            .as_ref()
            .is_some_and(|object| object.1 == OWNED && object.2.is_empty())
    );
    assert_eq!(custody.writes.get(), 0);
    controller
        .compose_store()
        .read_only(|db| {
            let row: (String, Id) = db.query_row(
                "SELECT state,identity FROM linux_test_allocation_v1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(row, ("linking".to_owned(), OWNED.0));
            Ok(())
        })
        .unwrap();
    drop(clone);
    drop(writer);
    drop(controller);

    let controller = VmController::open(root.path(), VmPolicy::default(), clock).unwrap();
    workspace.boot.set([60; 16]);
    let next = workspace.enrollment();
    let store = controller.compose_store();
    assert!(
        StorageWriter::recover_previous_boot(store, &next, &workspace, &&custody, allocation, NOW,)
            .is_err()
    );
    assert!(StorageWriter::acquire(store, &next, &workspace, &&custody).is_err());
    assert!(custody.slot.borrow().is_some());
    custody.set_fault(FixtureFault::Reboot, true);
    StorageWriter::recover_previous_boot(store, &next, &workspace, &&custody, allocation, NOW)
        .unwrap();
    let writer = StorageWriter::acquire(store, &next, &workspace, &&custody).unwrap();
    assert!(custody.slot.borrow().is_none());
    assert_eq!(custody.releases.get(), 1);
    assert_eq!(writer.charged_bytes().unwrap(), 0);
}

fn preparation_id(ino: u64) -> PreparedIdentity {
    PreparedIdentity {
        volume: 4,
        file: u128::from(ino).to_le_bytes(),
        created: UNIX_EPOCH + Duration::from_secs(10),
    }
}

fn publish_fixture_pair(
    clone: &ReservedClone<'_, TestClock>,
    writer: &StorageWriter<'_, Guard<'_>>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    custody: &Custody,
) -> [PreparedIdentity; 3] {
    let key = session.key();
    let parent = preparation_id(9);
    let slot = preparation_id(10);
    let disk = preparation_id(11);
    let vars = preparation_id(12);
    for checkpoint in [
        Checkpoint::Root(parent),
        Checkpoint::Slot(slot),
        Checkpoint::Leaf(PreparationLeaf::Vars, vars),
        Checkpoint::Leaf(PreparationLeaf::Disk, disk),
    ] {
        custody.preparation.borrow_mut().push(checkpoint);
        session.checkpoint(key, checkpoint).unwrap();
    }
    let evidence = [disk, vars].map(|identity| ArtifactEvidence {
        identity: FileIdentity {
            volume: identity.volume,
            file: identity.file,
        },
        directory: slot.file,
        pin: ArtifactPin {
            size: 1,
            sha256: [5; 32],
        },
    });
    assert_eq!(
        clone
            .while_authorized(
                writer.enrollment,
                writer.held,
                |_| Ok(0),
                |db| { session.finish(db, clone.slots, evidence, None, || Ok(NOW)) }
            )
            .unwrap(),
        Ok(())
    );
    [slot, vars, disk]
}

#[test]
fn preparation_handoff_retains_the_charge_until_expiry_and_disposal_replays() {
    let root = private_temp();
    let clock = controller_clock();
    let controller = VmController::open(root.path(), VmPolicy::default(), clock).unwrap();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let store = controller.compose_store();
    let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
    let clone = tracked_clone(&controller, &writer);
    let session = clone.begin_preparation(&writer, NOW).unwrap();
    let key = session.key();
    let [slot, vars, disk] = publish_fixture_pair(&clone, &writer, &session, &custody);
    assert_eq!(custody.creates.get(), 0);
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
    assert!(matches!(
        session.claim_released(key).unwrap(),
        CleanupClaim::Refused
    ));

    let vm: Id = store
        .read_only(|db| {
            Ok(db.query_row("SELECT vm FROM linux_test_allocation_v1", [], |r| r.get(0))?)
        })
        .unwrap();
    let first = start_prepared(&controller, &session, vm, 2);
    let stopped = stop_owner(&controller, vm, first, 3);
    custody.released_boot.set(Some(first));
    session.settle_boot_release(stopped).unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());

    let second = start_prepared(&controller, &session, vm, 4);
    let stop = stop_owner(&controller, vm, second, 5);
    assert!(session.settle_boot_release(stopped).is_err());
    assert!(session.settle_boot_release(stop).is_err());
    custody.released_boot.set(Some(second));
    session.settle_boot_release(stop).unwrap();
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());

    let live = start_prepared(&controller, &session, vm, 6);
    // The ledger holds the pair until expiry, even though the original
    // preparation worker is already released.
    let expired = NOW + i64::try_from(crate::vm::DEFAULT_LEASE_SECONDS).unwrap() * 1000;
    store
        .transact(|db| {
            let due = crate::store::vm::expiry_claims(db, expired)?;
            assert_eq!(due.len(), 1);
            Ok(())
        })
        .unwrap();
    drop(session);
    let session = preparation::PreparationSession::new(&writer, clone.allocation(), expired);
    assert!(session.claim_released(session.key()).is_err());
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
    custody.released_boot.set(Some(live));
    check_preparation_disposal(&writer, &session, &custody, [slot, vars, disk]);
}

fn start_prepared(
    controller: &VmController<TestClock>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    vm: Id,
    nonce: u8,
) -> BootEpoch {
    let worker = admit_run_action(controller, vm, Operation::Start, nonce);
    let boot = register_fixture_boot(controller, session, &worker, nonce);
    assert_eq!(
        controller.finish(&worker, Completion::Succeeded).unwrap(),
        Status::Succeeded
    );
    boot
}

fn register_fixture_boot(
    controller: &VmController<TestClock>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    worker: &PendingOperation,
    nonce: u8,
) -> BootEpoch {
    let request = fixture_boot_request(controller, worker, nonce);
    let store = controller.compose_store();
    let prior = store
        .read_only(|db| {
            let scope = db.query_row("SELECT scope_id FROM linux_test_allocation_v1", [], |r| {
                r.get(0)
            })?;
            Ok(crate::store::vm::linux_test::current_boot(db, scope)?.map(|boot| (scope, boot)))
        })
        .unwrap();
    if let Some((scope, prior)) = prior {
        // This synthetic v19 fixture exercises release accounting without
        // native media. Restart preparation is exercised by launch tests.
        let allocation = session.key();
        return store
            .transact(|db| {
                crate::store::vm::linux_test::record_restart(
                    db,
                    allocation.operation,
                    scope,
                    prior,
                    request,
                )
            })
            .unwrap();
    }
    session.register_boot(request).unwrap()
}

fn fixture_boot_request(
    controller: &VmController<TestClock>,
    worker: &PendingOperation,
    nonce: u8,
) -> BootRequest {
    let operation = controller
        .compose_store()
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT operation_id FROM vm_operations WHERE activity_id=?1",
                [worker.activity_id()],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    BootRequest {
        operation,
        activity: worker.activity_id(),
        boot: [nonce; 16],
        worker: [nonce + 30; 16],
        transport: [nonce + 60; 16],
    }
}

fn stop_owner(
    controller: &VmController<TestClock>,
    vm: Id,
    boot: BootEpoch,
    nonce: u8,
) -> ReleaseOwner {
    let stop = admit_run_action(controller, vm, Operation::Stop, nonce);
    assert!(controller.finish(&stop, Completion::Succeeded).is_err());
    ReleaseOwner {
        activity: stop.activity_id(),
        route: ReleaseRoute::Stop,
        boot: Some(boot),
    }
}

fn admit_run_action(
    controller: &VmController<TestClock>,
    vm: Id,
    operation: Operation<'_>,
    nonce: u8,
) -> PendingOperation {
    let request = Request {
        principal: OWNER,
        request_id: key(nonce),
        vm,
        operation,
        disk: DiskClaim::default(),
    };
    let host = HostObservation {
        capacity: Some(Capacity {
            managed_bytes: 0,
            free_bytes: 100 * 1024 * MIB,
        }),
        ..HOST
    };
    let Admission::Admitted(worker) = controller.admit(&request, host, RESOURCES).unwrap() else {
        panic!("expected run action admission");
    };
    worker
}

fn check_preparation_disposal(
    writer: &StorageWriter<'_, Guard<'_>>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    custody: &Custody,
    [slot, vars, disk]: [PreparedIdentity; 3],
) {
    let key = session.key();
    let CleanupClaim::Released(mut cleanup) = session.claim_released(key).unwrap() else {
        panic!("expected released claim");
    };
    assert!(matches!(
        session.claim_released(key).unwrap(),
        CleanupClaim::Refused
    ));
    assert_eq!(
        cleanup
            .observe_allocation(&[slot, vars, disk])
            .unwrap()
            .live_objects,
        3
    );
    cleanup
        .begin_disposal(DisposalProgress::Leaf(PreparationLeaf::Vars))
        .unwrap();
    let (vm, old_owner, new_owner) = writer.store.transact(|db| {
        let (vm, current): (Id, i64) = db.query_row(
            "SELECT a.vm,v.cleanup_id FROM linux_test_allocation_v1 a JOIN vm_instances v ON v.id=a.vm",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let replacement = crate::store::vm::activity(db, "arxd", vm, Action::Expire, NOW)?;
        db.execute("UPDATE vm_instances SET cleanup_id=?2 WHERE id=?1", params![vm,replacement])?;
        Ok((vm, current, replacement))
    }).unwrap();
    assert!(
        cleanup
            .begin_disposal(DisposalProgress::Leaf(PreparationLeaf::Disk))
            .is_err()
    );
    let ran = Cell::new(false);
    assert!(
        cleanup
            .disposal_effect(DisposalProgress::Leaf(PreparationLeaf::Vars), &mut || {
                ran.set(true);
                Ok(())
            })
            .is_err()
    );
    assert!(!ran.get());
    assert!(cleanup.observe_allocation(&[slot, vars, disk]).is_err());
    writer
        .store
        .transact(|db| {
            assert_eq!(
                db.execute(
                    "UPDATE vm_instances SET cleanup_id=?2 WHERE id=?1 AND cleanup_id=?3",
                    params![vm, old_owner, new_owner]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Leaf(PreparationLeaf::Vars, vars),
        DisposalProgress::Leaf(PreparationLeaf::Vars),
    );
    custody.hidden_objects.set(1);
    assert!(cleanup.observe_allocation(&[slot, disk]).is_err());
    custody.hidden_objects.set(0);
    assert_eq!(
        cleanup
            .observe_allocation(&[slot, disk])
            .unwrap()
            .live_objects,
        2
    );
    cleanup
        .begin_disposal(DisposalProgress::Leaf(PreparationLeaf::Disk))
        .unwrap();
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Leaf(PreparationLeaf::Disk, disk),
        DisposalProgress::Leaf(PreparationLeaf::Disk),
    );
    cleanup.begin_disposal(DisposalProgress::Slot).unwrap();
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Slot(slot),
        DisposalProgress::Slot,
    );
    custody.hidden_bytes.set(1);
    assert!(cleanup.settle().is_err());
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
    custody.hidden_bytes.set(0);
    let CleanupClaim::Released(cleanup) = session.claim_released(key).unwrap() else {
        panic!("expected scoped retry");
    };
    cleanup.settle().unwrap();
    assert!(
        matches!(session.claim_released(key).unwrap(), CleanupClaim::Settled(found) if found == key)
    );
    assert_eq!(writer.charged_bytes().unwrap(), 0);
}

fn remove_fixture_member(
    cleanup: &mut impl ReleasedPreparation,
    custody: &Custody,
    checkpoint: Checkpoint,
    step: DisposalProgress,
) {
    dispose_checkpointed(cleanup, step, || -> io::Result<()> {
        custody
            .preparation
            .borrow_mut()
            .retain(|entry| *entry != checkpoint);
        Ok(())
    })
    .unwrap();
}

struct CloseAfterRoot<'a> {
    session: &'a dyn PreparationEffects,
    controller: &'a VmController<TestClock>,
}

impl PreparationJournal for CloseAfterRoot<'_> {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()> {
        self.session.checkpoint(key, change)?;
        if matches!(change, Checkpoint::Root(_)) {
            self.controller
                .close_admission()
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl PreparationEffects for CloseAfterRoot<'_> {
    fn effect(
        &self,
        key: PreparationKey,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.session.effect(key, run)
    }
}

#[test]
fn real_preparation_runner_gates_creation_and_disposes_through_the_storage_adapter() {
    for close_before_mkdir in [false, true] {
        let state = private_temp();
        let data = private_temp();
        let controller =
            VmController::open(state.path(), VmPolicy::default(), controller_clock()).unwrap();
        let workspace = Workspace::new();
        let enrollment = workspace.enrollment();
        let custody = Custody {
            preparation_root: Some(data.path().to_owned()),
            ..Custody::default()
        };
        let store = controller.compose_store();
        let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
        let clone = tracked_clone(&controller, &writer);
        let session = clone.begin_preparation(&writer, NOW).unwrap();
        let key = session.key();
        let path = slot_path(data.path(), key.generation).unwrap();
        if close_before_mkdir {
            let runner = CloseAfterRoot {
                session: &session,
                controller: &controller,
            };
            assert!(matches!(
                TestSlot::create(data.path(), key, &runner),
                Err(PrepareError::Io(io::ErrorKind::PermissionDenied))
            ));
            assert!(!path.exists());
            assert!(
                store
                    .read_only(|db| Ok(db.query_row(
                        "SELECT root IS NOT NULL AND slot IS NULL FROM linux_test_preparation_v1",
                        [],
                        |r| r.get::<_, bool>(0),
                    )?))
                    .unwrap()
            );
            assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
            continue;
        }
        let assets = RunnerAssets::new();
        let slot = TestSlot::create(data.path(), key, &session).unwrap();
        let root = identity(&open_directory(data.path()).unwrap()).unwrap();
        let prepared = slot
            .prepare_clone(
                assets.golden_asset(),
                assets.vars_asset(),
                limits(),
                |plan| {
                    assert_eq!(workspace.held_metadata_permits.get(), 1);
                    assert!(session.checkpoint(key, Checkpoint::Root(root)).is_err());
                    write_overlay(plan)
                },
            )
            .unwrap();
        assert_eq!(workspace.held_metadata_permits.get(), 0);
        assert!(
            prepared
                .pair()
                .iter()
                .all(|artifact| artifact.path.exists())
        );
        drop(slot);
        assert_eq!(
            recover_interrupted(data.path(), key, &session),
            InterruptedSlot::Cleared
        );
        assert!(!path.exists());
        assert_eq!(writer.charged_bytes().unwrap(), 0);
        assert_eq!(
            recover_interrupted(data.path(), key, &session),
            InterruptedSlot::Cleared
        );
    }
}

#[test]
fn interrupted_prepared_starts_recover_before_and_after_registration_on_first_and_later_boots() {
    for previous_stop in [false, true] {
        for registered in [false, true] {
            check_start_restart(previous_stop, registered);
        }
    }
}

type RunReceipt = (i64, Id, Option<i64>);

fn run_receipt(store: &crate::store::vm::VmStore) -> Option<RunReceipt> {
    store
        .read_only(|db| {
            Ok(db
                .query_row(
                    "SELECT epoch,operation,release_owner FROM linux_test_run_v1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
        })
        .unwrap()
}

fn check_start_restart(previous_stop: bool, registered: bool) {
    let root = private_temp();
    let workspace = Workspace::new();
    let enrollment = workspace.enrollment();
    let custody = Custody::default();
    let open = || VmController::open(root.path(), VmPolicy::default(), controller_clock()).unwrap();
    let (allocation, vm, prior, interrupted, boot) = {
        let controller = open();
        let store = controller.compose_store();
        let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
        let clone = tracked_clone(&controller, &writer);
        let session = clone.begin_preparation(&writer, NOW).unwrap();
        publish_fixture_pair(&clone, &writer, &session, &custody);
        let vm = store
            .read_only(|db| {
                Ok(
                    db.query_row("SELECT vm FROM linux_test_allocation_v1", [], |r| {
                        r.get::<_, Id>(0)
                    })?,
                )
            })
            .unwrap();
        if previous_stop {
            let first = start_prepared(&controller, &session, vm, 2);
            let stop = stop_owner(&controller, vm, first, 3);
            custody.released_boot.set(Some(first));
            session.settle_boot_release(stop).unwrap();
            assert_eq!(
                run_receipt(store),
                Some((first.epoch, first.request.operation, Some(stop.activity)))
            );
        }
        let prior = run_receipt(store);
        let worker = admit_run_action(&controller, vm, Operation::Start, 4);
        let boot = registered.then(|| register_fixture_boot(&controller, &session, &worker, 4));
        (clone.allocation(), vm, prior, worker.activity_id(), boot)
    };

    let controller = open();
    let store = controller.compose_store();
    let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
    let session = preparation::PreparationSession::new(&writer, allocation, NOW);
    let (state, owner, status, confirmed) = store
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT v.state,v.cleanup_id,o.status,o.cleanup_confirmed
         FROM vm_instances v JOIN vm_operations o ON o.vm=v.id WHERE v.id=?1 AND o.activity_id=?2",
                params![vm, interrupted],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<bool>>(3)?,
                    ))
                },
            )?)
        })
        .unwrap();
    assert_eq!(status, Status::Interrupted.code());
    if let Some(boot) = boot {
        assert_eq!((state, confirmed), (3, Some(false)));
        let owner = ReleaseOwner {
            activity: owner.unwrap(),
            route: ReleaseRoute::Recovery,
            boot: Some(boot),
        };
        assert!(session.settle_boot_release(owner).is_err());
        custody.released_boot.set(Some(boot));
        session.settle_boot_release(owner).unwrap();
        assert_eq!(
            run_receipt(store),
            Some((boot.epoch, boot.request.operation, Some(owner.activity)))
        );
    } else {
        assert_eq!((state, owner, confirmed), (1, None, Some(true)));
        assert_eq!(run_receipt(store), prior);
    }
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
    let retry = start_prepared(&controller, &session, vm, 5);
    assert_eq!(
        retry.epoch,
        boot.map_or_else(|| prior.map_or(1, |r| r.0 + 1), |r| r.epoch + 1)
    );
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
}
