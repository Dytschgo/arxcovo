//! Hosted state-machine fixture for the installed owner writer.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    store::vm::linux_test::disposal_owner,
    vm::linux_storage::native::{
        directory_identity,
        effects::{
            NativeAuthority, NativeWriter, fixture_incarnation,
            owner_authority::{
                InstalledOwnerAuthority, InstalledWriterIssuer, InstalledWriterLease,
                OwnerDirectories, OwnerMetadata, RuntimeDirectory,
                contract::{
                    Assignment, DisposalIntent, EnrollmentPin, LeasePin, PriorBoot, QuotaLimits,
                    Released, WorkerRelease, admission_reserves,
                },
                quota::{QuotaClient, fixture_client},
            },
        },
        provisioning::metadata::{MetadataFence, MetadataObservation, MetadataObserver},
    },
};
use rusqlite::{Connection, OpenFlags};
use std::{
    cell::OnceCell,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

const UID: u32 = 1000;
const GID: u32 = 1001;
const CLAIM_GID: u32 = 1002;
const SCOPE: Id = [31; 16];
const BOOT_A: Id = [0xa1; 16];
const BOOT_B: Id = [0xb2; 16];
const OUTER_BYTES: u64 = 64 * 1024 * MIB;

struct Fixture {
    state: tempfile::TempDir,
    data: tempfile::TempDir,
    workspace: File,
    anchor: File,
    outer: File,
    runtime: File,
    enrollment_boot: Cell<Id>,
    observer_down: Cell<bool>,
    bind_failure: Cell<Option<BindFailure>>,
    bind_attempt: Cell<Option<Allocation>>,
    catalog_reader: RefCell<Option<Connection>>,
    claim_headroom: Cell<Option<(u64, u64)>>,
    hidden_bytes: Cell<u64>,
    /// A name this scope's quota does not account for, as for a file of another group.
    uncharged: RefCell<Option<PathBuf>>,
    interrupt_unlink: Cell<bool>,
    prior_boot: Cell<Id>,
    stopped: Cell<Option<ReleaseOwner>>,
    bound_epoch: Cell<Option<WriterEpoch>>,
    held_lease: Cell<Option<LeasePin>>,
    inode_edges: RefCell<Vec<(u64, u64)>>,
}

impl Fixture {
    fn new() -> Self {
        let data = private_temp();
        let work = data.path().join("work");
        make_directory(&work, 0o700);
        make_directory(&work.join("claim"), 0o2770);
        make_directory(&work.join("run"), 0o700);
        let outer = data.path().join("outer");
        make_directory(&outer, 0o700);
        make_directory(&data.path().join("golden"), 0o700);
        Self {
            state: private_temp(),
            workspace: File::open(&work).unwrap(),
            anchor: File::open(work.join("claim")).unwrap(),
            runtime: File::open(work.join("run")).unwrap(),
            outer: File::open(outer).unwrap(),
            data,
            enrollment_boot: Cell::new(BOOT),
            observer_down: Cell::new(false),
            bind_failure: Cell::new(None),
            bind_attempt: Cell::new(None),
            catalog_reader: RefCell::new(None),
            claim_headroom: Cell::new(None),
            hidden_bytes: Cell::new(0),
            uncharged: RefCell::new(None),
            interrupt_unlink: Cell::new(false),
            prior_boot: Cell::new(BOOT_A),
            stopped: Cell::new(None),
            bound_epoch: Cell::new(None),
            held_lease: Cell::new(None),
            inode_edges: RefCell::new(Vec::new()),
        }
    }

    fn anchor(&self) -> PathBuf {
        self.data.path().join("work/claim")
    }

    fn runtime(&self) -> PathBuf {
        self.data.path().join("work/run")
    }

    fn connect(&self) -> Result<Connection, Denied> {
        Connection::open_with_flags(
            self.state.path().join("activity.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| FIXTURE_REFUSED)
    }

    fn usage(&self) -> io::Result<ClaimAllocation> {
        let anchor = self.anchor();
        let mut live_objects = 1;
        let mut blocks = fs::metadata(&anchor)?.blocks();
        for entry in fs::read_dir(&anchor)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            live_objects += 1;
            blocks += metadata.blocks();
            if metadata.is_dir() {
                for member in fs::read_dir(entry.path())? {
                    let member = member?;
                    if self.uncharged.borrow().as_ref() == Some(&member.path()) {
                        continue;
                    }
                    live_objects += 1;
                    blocks += member.metadata()?.blocks();
                }
            }
        }
        // A staged O_TMPFILE has no directory entry. Attribute only an
        // anonymous descriptor created inside this test's unique claim.
        for fd in fs::read_dir("/proc/thread-self/fd")? {
            let path = fd?.path();
            if let Ok(target) = fs::read_link(&path)
                && target.parent() == Some(&anchor)
                && target
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"#"))
            {
                let file = fs::metadata(path)?;
                if file.nlink() == 0 {
                    live_objects += 1;
                    blocks += file.blocks();
                }
            }
        }
        Ok(ClaimAllocation {
            live_objects,
            charged_bytes: blocks * 512 + self.hidden_bytes.get(),
        })
    }

    fn enrollment<'a>(&self, paths: &'a [PathBuf; 3]) -> Enrollment<'a> {
        let mut enrollment = Workspace::new().enrollment();
        enrollment.paths = EnrollmentPaths {
            workspace: &paths[0],
            outer: &paths[1],
            golden: &paths[2],
        };
        enrollment.boot = self.enrollment_boot.get();
        let identity = directory_identity(self.workspace.as_fd()).unwrap();
        let outer = disjoint_outer(identity);
        enrollment.bound.workspace = identity;
        enrollment.bound.outer = outer;
        enrollment.scope.workspace = identity;
        enrollment.scope.outer = outer;
        enrollment.golden = disjoint_golden(identity);
        enrollment.scope.workspace_inode_floor = NonZeroU64::new(4096).unwrap();
        enrollment
    }

    fn custody(&self, enrollment: &Enrollment<'_>, allocation: Option<Allocation>) -> Backend<'_> {
        let workspace = enrollment.bound.workspace;
        let pin = EnrollmentPin {
            binding: enrollment.binding(),
            journal: enrollment.journal_binding(),
            issuer: [12; 16],
            invocation: [13; 16],
            boot: enrollment.boot,
            workspace,
            workspace_incarnation: fixture_incarnation(self.workspace.as_fd(), workspace.mount)
                .unwrap()
                .0,
            outer: enrollment.bound.outer,
            ext4_uuid: enrollment.bound.workspace_uuid,
            outer_fsid: enrollment.outer.fsid,
            metadata_profile: enrollment.outer.metadata_profile,
            owner: UID,
            primary_gid: GID,
        };
        let scope = ClaimScope {
            id: SCOPE,
            gid: CLAIM_GID,
            anchor: fixture_incarnation(self.anchor.as_fd(), pin.workspace.mount)
                .unwrap()
                .0,
            baseline_objects: 1,
            baseline_bytes: self.anchor.metadata().unwrap().blocks() * 512,
        };
        let authority = InstalledOwnerAuthority::new(
            pin,
            allocation,
            scope,
            self.claim_headroom.get().map_or(
                QuotaLimits {
                    objects: 16,
                    bytes: enrollment.bound.bytes,
                },
                |(bytes, objects)| QuotaLimits {
                    objects: scope.baseline_objects + objects,
                    bytes: scope.baseline_bytes + bytes,
                },
            ),
            OwnerDirectories {
                workspace: self.workspace.as_fd(),
                anchor_name: c"claim",
                anchor: self.anchor.as_fd(),
                runtime: Some(RuntimeDirectory {
                    name: c"run",
                    fd: self.runtime.as_fd(),
                    identity: directory_identity(self.runtime.as_fd()).unwrap(),
                }),
            },
            self,
            OwnerMetadata {
                observer: self,
                outer: self.outer.as_fd(),
                fsid: pin.outer_fsid,
                profile: pin.metadata_profile,
            },
        )
        .unwrap()
        .with_fixture_kernel();
        Backend { authority, pin }
    }
}

fn make_directory(path: &Path, mode: u32) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn disjoint_identity(base: DirectoryIdentity, workspace: DirectoryIdentity) -> DirectoryIdentity {
    let mount = if base.mount == 0 || base.mount == workspace.mount {
        if workspace.mount == 1 { 2 } else { 1 }
    } else {
        base.mount
    };
    let device = if base.device == workspace.device {
        (workspace.device.0.wrapping_add(1), workspace.device.1)
    } else {
        base.device
    };
    let inode = if base.inode == 0 { 1 } else { base.inode };
    DirectoryIdentity {
        mount,
        device,
        inode,
    }
}

fn disjoint_outer(workspace: DirectoryIdentity) -> DirectoryIdentity {
    disjoint_identity(OUTER, workspace)
}

fn disjoint_golden(workspace: DirectoryIdentity) -> DirectoryIdentity {
    disjoint_identity(GOLDEN, workspace)
}

struct Backend<'a> {
    authority: InstalledOwnerAuthority<'a>,
    pin: EnrollmentPin,
}

impl<'a> WriterCustody for &'a Backend<'a> {
    type Guard = NativeWriter<'a>;

    fn acquire(
        &self,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
    ) -> Result<Self::Guard, Denied> {
        let backend = *self;
        assert_eq!(
            (workspace, binding),
            (backend.pin.workspace, backend.pin.binding)
        );
        NativeWriter::from_fixture(backend.authority.lock()?, backend.pin)
    }
}

impl HeldDirectories for Fixture {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        let workspace = directory_identity(self.workspace.as_fd())?;
        Ok(match directory {
            Directory::Workspace => workspace,
            Directory::Outer => disjoint_outer(workspace),
        })
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        let mut counters = Workspace::new().counters(directory)?;
        if directory == Directory::Workspace {
            let used = self
                .usage()
                .map_err(|_| crate::vm::linux_storage::UNKNOWN)?;
            counters.inodes = 8192;
            counters.inodes_available = 4100 - (used.live_objects - 1);
            counters.inodes_free = counters.inodes_available;
        }
        Ok(counters)
    }
}

impl EnrollmentEvidence for Fixture {
    fn provisioning(&self) -> Result<LiveProvisioning, NativeRefusal> {
        let mut bound = Workspace::new().enrollment().bound;
        let workspace = directory_identity(self.workspace.as_fd())?;
        bound.workspace = workspace;
        bound.outer = disjoint_outer(workspace);
        Ok(LiveProvisioning {
            boot: self.enrollment_boot.get(),
            hard_bound: Some(bound),
        })
    }

    fn hold_metadata(&self, remaining: u64) -> Result<Box<dyn MetadataPermit + '_>, NativeRefusal> {
        let available = self.counters(Directory::Workspace)?.inodes_available;
        self.inode_edges.borrow_mut().push((available, remaining));
        if !admission_reserves(available, OUTER_BYTES, remaining) {
            return Err(crate::vm::linux_storage::UNKNOWN);
        }
        Ok(Box::new(Metadata))
    }

    fn resolve(&self, directory: Directory, _: &Path) -> Result<DirectoryIdentity, NativeRefusal> {
        self.identity(directory)
    }

    fn golden(&self, _: &Path) -> Result<GoldenRoot, NativeRefusal> {
        let workspace = directory_identity(self.workspace.as_fd())?;
        Ok(GoldenRoot {
            identity: disjoint_golden(workspace),
            read_only: true,
        })
    }

    fn verify_golden_pair(
        &self,
        _: PairSlots,
        _: [ArtifactEvidence; 2],
    ) -> Result<(), NativeRefusal> {
        Ok(())
    }
}

struct Metadata;

impl MetadataObserver for Fixture {
    fn exclude_balance(
        &self,
        outer: BorrowedFd<'_>,
        fsid: Id,
        profile: u64,
    ) -> Result<Box<dyn MetadataFence + '_>, NativeRefusal> {
        assert_eq!(
            directory_identity(outer)?,
            directory_identity(self.outer.as_fd())?
        );
        assert_eq!((fsid, profile), ([21; 16], 32));
        Ok(Box::new(Metadata))
    }
}

impl MetadataPermit for Metadata {
    fn check(&self) -> Result<(), NativeRefusal> {
        Ok(())
    }
}

impl MetadataFence for Metadata {
    fn observe(&self, _: BorrowedFd<'_>) -> Result<MetadataObservation, NativeRefusal> {
        unreachable!("controlled capacity fixture supplies the allocator sample")
    }
}

#[derive(Clone, Copy)]
enum BindFailure {
    Refused,
    ObserverLost,
    CatalogReader,
}

struct Lease<'a> {
    fixture: &'a Fixture,
    pin: Cell<LeasePin>,
    initial: QuotaClient<'a>,
    claim: OnceCell<QuotaClient<'a>>,
}

impl Fixture {
    fn observer_for(&self, pin: &LeasePin) -> QuotaClient<'_> {
        fixture_client(pin, || {
            if self.observer_down.get() {
                return Err(FIXTURE_REFUSED);
            }
            self.usage().map_err(|_| FIXTURE_REFUSED)
        })
    }
}

impl InstalledWriterIssuer for Fixture {
    fn hold(&self, expected: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
        let pin = LeasePin {
            assignment: *expected,
            lease: [41; 16],
            generation: 42,
        };
        self.held_lease.set(Some(pin));
        Ok(Box::new(Lease {
            fixture: self,
            pin: Cell::new(pin),
            initial: self.observer_for(&pin),
            claim: OnceCell::new(),
        }))
    }
}

impl InstalledWriterLease for Lease<'_> {
    fn check(&self) -> Result<LeasePin, Denied> {
        Ok(self.pin.get())
    }

    fn bind(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<LeasePin, Denied> {
        let db = self.fixture.connect()?;
        let failure = self.fixture.bind_failure.take();
        if matches!(failure, Some(BindFailure::CatalogReader)) {
            db.execute_batch("BEGIN DEFERRED")
                .map_err(|_| FIXTURE_REFUSED)?;
        }
        let committed: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM linux_test_writer_v1 w
             JOIN vm_operations o ON o.operation_id=?3 AND o.activity_id=?4
             JOIN vm_generations g ON g.vm_id=o.vm AND g.id=?5
             JOIN vm_artifacts d ON d.generation_id=g.id AND d.object_key=?6 AND d.role='disk'
             JOIN vm_artifacts v ON v.generation_id=g.id AND v.object_key=?7 AND v.role='vars'
             WHERE w.binding=?1 AND w.epoch=?2 AND o.status=0 AND g.active=0)",
                params![
                    epoch.binding,
                    epoch.number,
                    allocation.operation,
                    allocation.activity,
                    allocation.generation,
                    allocation.key,
                    allocation.vars
                ],
                |row| row.get(0),
            )
            .map_err(|_| FIXTURE_REFUSED)?;
        if !committed || self.pin.get().assignment.allocation.is_some() {
            return Err(FIXTURE_REFUSED);
        }
        self.fixture.bind_attempt.set(Some(allocation));
        match failure {
            Some(BindFailure::Refused) => return Err(FIXTURE_REFUSED),
            Some(BindFailure::ObserverLost) => self.fixture.observer_down.set(true),
            Some(BindFailure::CatalogReader) => {
                self.fixture.catalog_reader.replace(Some(db));
                return Err(FIXTURE_REFUSED);
            }
            None => {}
        }
        let mut pin = self.pin.get();
        pin.assignment.allocation = Some(allocation);
        self.claim
            .set(self.fixture.observer_for(&pin))
            .map_err(|_| FIXTURE_REFUSED)?;
        self.fixture.bound_epoch.set(Some(epoch));
        self.pin.set(pin);
        Ok(pin)
    }

    fn released(&self) -> Result<Released, Denied> {
        let pin = self.pin.get();
        let allocation = pin.assignment.allocation.ok_or(FIXTURE_REFUSED)?;
        let owner = disposal_owner(&self.fixture.connect()?, allocation.operation, SCOPE)
            .map_err(|_| FIXTURE_REFUSED)?
            .or(self.fixture.stopped.get());
        let worker = owner
            .and_then(|owner| owner.boot)
            .map_or(WorkerRelease::NeverLaunched, WorkerRelease::Reaped);
        Ok(Released { pin, worker, owner })
    }

    fn disposal_intent(&self) -> Result<DisposalIntent, Denied> {
        let pin = self.pin.get();
        let allocation = pin.assignment.allocation.ok_or(FIXTURE_REFUSED)?;
        let db = self.fixture.connect()?;
        let (owner, object) = db
            .query_row(
                "SELECT flat_cleanup_owner,identity FROM linux_test_allocation_v1
             WHERE operation=?1 AND recovering=1 AND dispose_intent=1",
                [allocation.operation],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Id>(1)?)),
            )
            .map_err(|_| FIXTURE_REFUSED)?;
        let selected = disposal_owner(&db, allocation.operation, SCOPE)
            .map_err(|_| FIXTURE_REFUSED)?
            .ok_or(FIXTURE_REFUSED)?;
        if owner != selected.activity || self.fixture.interrupt_unlink.replace(false) {
            return Err(FIXTURE_REFUSED);
        }
        Ok(DisposalIntent {
            pin,
            owner: selected,
            object: ObjectIdentity(object),
        })
    }

    fn prior_boot(&self) -> Result<PriorBoot, Denied> {
        let pin = self.pin.get();
        let enrollment = pin.assignment.enrollment;
        Ok(PriorBoot {
            pin,
            boot: self.fixture.prior_boot.get(),
            journal: enrollment.journal,
            ext4_uuid: enrollment.ext4_uuid,
        })
    }

    fn observer(&self) -> Result<&QuotaClient<'_>, Denied> {
        Ok(self.claim.get().unwrap_or(&self.initial))
    }
}

#[test]
fn disjoint_outer_avoids_workspace_mount_and_device_collisions() {
    let cases = [
        DirectoryIdentity {
            mount: 42,
            device: (8, 1),
            inode: 100,
        },
        DirectoryIdentity {
            mount: 2,
            device: (8, 1),
            inode: 3,
        },
        DirectoryIdentity {
            mount: 1,
            device: (8, 1),
            inode: 1,
        },
        DirectoryIdentity {
            mount: u64::MAX,
            device: (u32::MAX, u32::MAX),
            inode: u64::MAX,
        },
        DirectoryIdentity {
            mount: 3,
            device: (9, 1),
            inode: 4,
        },
    ];
    for workspace in cases {
        for synthetic in [
            disjoint_outer(workspace),
            disjoint_golden(workspace),
            disjoint_identity(workspace, workspace),
            disjoint_identity(
                DirectoryIdentity {
                    mount: 0,
                    device: workspace.device,
                    inode: 0,
                },
                workspace,
            ),
        ] {
            assert_ne!(synthetic.mount, 0);
            assert_ne!(synthetic.mount, workspace.mount);
            assert_ne!(synthetic.device, workspace.device);
            assert_ne!(synthetic.inode, 0);
        }
    }
}

#[path = "installed/scenarios.rs"]
mod scenarios;
