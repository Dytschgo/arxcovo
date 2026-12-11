//! Store-backed fixture for the scoped sweep and the LH-03 probe: a real
//! `VmStore` ledger, enrollment and reserved TEST clone, driven through the
//! canonical `StorageWriter`, over the typed claim model in `model`.
#![forbid(unsafe_code)]

use crate::{
    service::application::tests::private_temp,
    store::vm::{
        VmStore,
        linux_test::{self, ReleaseOwner},
    },
    vm::{
        ArtifactEvidence, BuildAdmission, BuildRequest, Capacity, Clock, ClockReading, DiskClaim,
        HostObservation, Id, Operation, Request, RequestId, Resources, Status, VmController,
        VmPolicy,
        linux_preparation::{Checkpoint, PreparationLeaf},
        linux_storage::{
            Counters, Directory, DirectoryIdentity, FilesystemScope, HeldDirectories,
            clone::{
                ReservedClone, StorageAdmission,
                enrollment::{
                    Enrollment, EnrollmentEvidence, EnrollmentPaths, FilesystemType, GoldenRoot,
                    HardBound, LiveProvisioning, MetadataPermit, OuterEnrollment,
                },
                writer::{
                    Allocation, ClaimAllocation, ClaimScope, CloneLayout, Denied, StorageEffects,
                    StorageWriter, receipt,
                },
            },
            preparation::{PreparationPhase, PreparedStorage},
        },
        paths::{ArtifactPin, FileIdentity},
        runtime::NativeRefusal,
        template::linux_prepare::recovery::{identity, open_directory},
    },
};
use std::{
    fs::{self, File},
    io,
    num::NonZeroU64,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
use tempfile::TempDir;

pub(in crate::vm::linux_storage) use super::model::{Guard, HEADROOM, Model, scope_of};
use super::model::{REFUSED, WORKSPACE};

pub(in crate::vm::linux_storage) const NOW: i64 = 1_800_000_000_000;
const MIB: u64 = 1024 * 1024;
/// The reserved charge of every fixture clone.
pub(in crate::vm::linux_storage) const DISK: DiskClaim = DiskClaim {
    images: MIB,
    metadata: 4096,
    staging: MIB,
};
const OWNER: &str = "fixture";
const BOOT: Id = [11; 16];
const OUTER: DirectoryIdentity = DirectoryIdentity {
    mount: 2,
    device: (8, 1),
    inode: 3,
};
const GOLDEN: DirectoryIdentity = DirectoryIdentity {
    mount: 3,
    device: (9, 1),
    inode: 4,
};
const WORKSPACE_BYTES: u64 = 64 * MIB;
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

const BOUND: HardBound = HardBound {
    revision: [12; 16],
    workspace: WORKSPACE,
    outer: OUTER,
    filesystem: FilesystemType::Ext4,
    workspace_uuid: [47; 16],
    outer_metadata_floor: NonZeroU64::new(MIB).unwrap(),
    bytes: WORKSPACE_BYTES,
};

/// Enrolled directories and their live provisioning evidence.
pub(in crate::vm::linux_storage) struct Workspace;

impl HeldDirectories for Workspace {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        Ok(match directory {
            Directory::Workspace => WORKSPACE,
            Directory::Outer => OUTER,
        })
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        let reserve = VmPolicy::default().free_floor + WORKSPACE_BYTES;
        let (bytes, available) = match directory {
            Directory::Workspace => (WORKSPACE_BYTES, WORKSPACE_BYTES),
            Directory::Outer => (reserve, reserve),
        };
        Ok(Counters {
            fragment_bytes: 1,
            blocks: bytes,
            blocks_free: bytes,
            blocks_available: available,
            inodes: 16,
            inodes_free: 12,
            inodes_available: 12,
            read_only: false,
        })
    }
}

struct Permit;

impl MetadataPermit for Permit {
    fn check(&self) -> Result<(), NativeRefusal> {
        Ok(())
    }
}

impl EnrollmentEvidence for Workspace {
    fn provisioning(&self) -> Result<LiveProvisioning, NativeRefusal> {
        Ok(LiveProvisioning {
            boot: BOOT,
            hard_bound: Some(BOUND),
        })
    }

    fn hold_metadata(&self, _: u64) -> Result<Box<dyn MetadataPermit + '_>, NativeRefusal> {
        Ok(Box::new(Permit))
    }

    fn resolve(&self, directory: Directory, _: &Path) -> Result<DirectoryIdentity, NativeRefusal> {
        self.identity(directory)
    }

    fn golden(&self, _: &Path) -> Result<GoldenRoot, NativeRefusal> {
        Ok(GoldenRoot {
            identity: GOLDEN,
            read_only: true,
        })
    }

    fn verify_golden_pair(
        &self,
        _: crate::vm::PairSlots,
        _: [ArtifactEvidence; 2],
    ) -> Result<(), NativeRefusal> {
        Ok(())
    }
}

fn enrollment() -> Enrollment<'static> {
    Enrollment {
        paths: EnrollmentPaths {
            workspace: Path::new("/test"),
            outer: Path::new("/backing"),
            golden: Path::new("/golden"),
        },
        outer: OuterEnrollment {
            primary_gid: 1000,
            image_names: [b"workspace.img", b"golden.img"],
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
        boot: BOOT,
        bound: BOUND,
        golden: GOLDEN,
        golden_pins: [1, 2].map(|tag| ArtifactPin {
            size: 1,
            sha256: [tag; 32],
        }),
        authority_revision: [24; 16],
        scope: FilesystemScope {
            workspace: WORKSPACE,
            outer: OUTER,
            filesystem_bytes: NonZeroU64::new(WORKSPACE_BYTES).unwrap(),
            workspace_inode_floor: NonZeroU64::new(8).unwrap(),
        },
    }
}

impl PreparedStorage for Guard<'_> {
    fn inspect_prepared(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        checkpoint: Checkpoint,
        _: PreparationPhase,
    ) -> Result<Id, Denied> {
        self.scoped("inspect", allocation, scope)?;
        let (root, slot) = self.slot(allocation)?;
        let (file, expected) = match checkpoint {
            Checkpoint::Root(id) => (open_directory(&root).map_err(|_| REFUSED)?, id),
            Checkpoint::Slot(id) => (open_directory(&slot).map_err(|_| REFUSED)?, id),
            Checkpoint::Leaf(role, id) => {
                (File::open(slot.join(role.name())).map_err(|_| REFUSED)?, id)
            }
        };
        (identity(&file).map_err(|_| REFUSED)? == expected)
            .then_some(expected.file)
            .ok_or(REFUSED)
    }

    fn check_preparation_usage(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        members: &[(Checkpoint, Id)],
        phase: PreparationPhase,
    ) -> Result<(), Denied> {
        let (_, slot) = self.slot(allocation)?;
        let mut expected = ClaimAllocation {
            live_objects: 0,
            charged_bytes: 0,
        };
        for &(checkpoint, id) in members {
            if self.inspect_prepared(allocation, scope, checkpoint, phase)? != id {
                return Err(REFUSED);
            }
            match checkpoint {
                Checkpoint::Root(_) => {}
                Checkpoint::Slot(_) => expected.live_objects += 1,
                Checkpoint::Leaf(role, _) => {
                    expected.live_objects += 1;
                    let leaf = fs::metadata(slot.join(role.name())).map_err(|_| REFUSED)?;
                    expected.charged_bytes += leaf.len();
                }
            }
        }
        (self.observe_allocation(allocation, scope)? == expected)
            .then_some(())
            .ok_or(REFUSED)
    }

    fn verify_prepared_artifact(
        &self,
        _: Allocation,
        _: ClaimScope,
        _: PreparationLeaf,
        _: ArtifactEvidence,
    ) -> Result<(), Denied> {
        Err(REFUSED)
    }

    fn verify_release_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied> {
        self.scoped("release-owner", allocation, scope)?;
        self.owns(allocation, owner)
    }

    fn sync_preparation_absence(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<(), Denied> {
        self.check_released(allocation, scope)?;
        let (_, slot) = self.slot(allocation)?;
        match fs::symlink_metadata(slot) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.sync_parent(allocation, scope)
            }
            _ => Err(REFUSED),
        }
    }
}

#[derive(Clone)]
pub(in crate::vm::linux_storage) struct TestClock(Arc<Mutex<ClockReading>>);

impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

/// Owns the VM store, enrollment and model; writers borrow from it.
pub(in crate::vm::linux_storage) struct Fixture {
    pub(in crate::vm::linux_storage) controller: VmController<TestClock>,
    pub(in crate::vm::linux_storage) workspace: Workspace,
    pub(in crate::vm::linux_storage) enrollment: Enrollment<'static>,
    pub(in crate::vm::linux_storage) model: Model,
    _state: TempDir,
}

impl Fixture {
    pub(in crate::vm::linux_storage) fn new() -> Self {
        let state = private_temp();
        let clock = TestClock(Arc::new(Mutex::new(ClockReading {
            utc_ms: NOW,
            monotonic: Instant::now(),
        })));
        let controller = VmController::open(state.path(), VmPolicy::default(), clock).unwrap();
        let model = Model::new(state.path().join("activity.sqlite3"));
        Self {
            controller,
            workspace: Workspace,
            enrollment: enrollment(),
            model,
            _state: state,
        }
    }

    pub(in crate::vm::linux_storage) fn store(&self) -> &VmStore {
        self.controller.compose_store()
    }

    pub(in crate::vm::linux_storage) fn writer(&self) -> StorageWriter<'_, Guard<'_>> {
        StorageWriter::acquire(
            self.store(),
            &self.enrollment,
            &self.workspace,
            &&self.model,
        )
        .unwrap()
    }

    /// Reserve one linked TEST clone through the shared VM admission.
    pub(in crate::vm::linux_storage) fn reserve(
        &self,
        writer: &StorageWriter<'_, Guard<'_>>,
        layout: CloneLayout,
    ) -> Box<ReservedClone<'_, TestClock>> {
        let (template, golden, proof) = seal(&self.controller);
        let request = Request {
            principal: OWNER,
            request_id: key(1),
            vm: [0; 16],
            operation: Operation::Clone {
                template,
                lease_seconds: None,
            },
            disk: DISK,
        };
        let StorageAdmission::Fresh(clone) = writer
            .reserve_clone(
                &self.controller,
                request,
                HOST,
                RESOURCES,
                (golden, proof),
                layout,
            )
            .unwrap()
            .unwrap()
        else {
            panic!("expected a fresh linked clone");
        };
        clone
    }

    /// Designate the staging cleanup owner through the canonical ledger.
    pub(in crate::vm::linux_storage) fn designate(&self, allocation: Allocation) -> ReleaseOwner {
        self.store()
            .transact(|db| {
                linux_test::designate_disposal(db, allocation.operation, allocation.operation, NOW)
            })
            .unwrap()
            .unwrap()
    }

    pub(in crate::vm::linux_storage) fn receipt(&self, allocation: Allocation) -> bool {
        let journal = self.enrollment.journal_binding();
        self.store()
            .read_only(|db| receipt(db, allocation, journal))
            .unwrap()
    }

    /// `(held allocations, recovering, dispose_intent)` of the journal.
    pub(in crate::vm::linux_storage) fn journal_row(&self) -> (i64, bool, bool) {
        self.store()
            .read_only(|db| {
                Ok(db.query_row(
                    "SELECT (SELECT count(*) FROM linux_test_allocation_v1
                             WHERE held_generation IS NOT NULL),
                            coalesce(max(recovering),0),coalesce(max(dispose_intent),0)
                     FROM linux_test_allocation_v1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?)
            })
            .unwrap()
    }
}

fn key(nonce: u8) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{nonce:016x}")).unwrap()
}

fn artifact(tag: u8) -> ArtifactEvidence {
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

fn seal(controller: &VmController<TestClock>) -> (Id, crate::vm::PairSlots, [ArtifactEvidence; 2]) {
    let build = BuildRequest {
        principal: OWNER,
        key: key(0),
        recipe: "e03a3012c18d20b8691490b580ab41e9",
        digest: [10; 32],
        retained: DiskClaim { staging: 0, ..DISK },
        transient: DISK,
    };
    let host = HostObservation {
        capacity: Some(Capacity {
            managed_bytes: 0,
            free_bytes: 100 * 1024 * MIB,
        }),
        ..HOST
    };
    let BuildAdmission::Fresh(slots, worker, _) = controller
        .admit_build(build, host, RESOURCES, |_, _| unreachable!())
        .unwrap()
        .unwrap()
    else {
        panic!("expected a fresh fixture build");
    };
    let staged = [
        slots.pair.disk,
        slots.pair.vars,
        slots.seed,
        slots.verification.disk,
        slots.verification.vars,
    ];
    let evidence = [1, 2, 3, 4, 5].map(artifact);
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
