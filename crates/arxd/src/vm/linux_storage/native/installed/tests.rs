#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::{
    NativeRefusal, UNKNOWN,
    clone::writer::WriterEpoch,
    native::{
        effects::{
            NativeAuthority,
            owner_authority::{
                InstalledWriterLease,
                contract::{Assignment, DisposalIntent, PriorBoot, Released},
                metadata::AllocatorPermit,
                quota::QuotaClient,
            },
        },
        lease::tests::{ALLOCATION, assignment},
    },
};
use std::{
    cell::Cell,
    fs::File,
    os::fd::{AsFd, OwnedFd},
    time::Instant,
};

struct Lease(LeasePin);

impl InstalledWriterLease for Lease {
    fn check(&self) -> Result<LeasePin, Denied> {
        Ok(self.0)
    }

    fn bind(&self, _: WriterEpoch, _: Allocation) -> Result<LeasePin, Denied> {
        Err(UNCONFIRMED)
    }

    fn released(&self) -> Result<Released, Denied> {
        Err(UNCONFIRMED)
    }

    fn disposal_intent(&self) -> Result<DisposalIntent, Denied> {
        Err(UNCONFIRMED)
    }

    fn prior_boot(&self) -> Result<PriorBoot, Denied> {
        Err(UNCONFIRMED)
    }

    fn observer(&self) -> Result<&QuotaClient<'_>, Denied> {
        Err(UNCONFIRMED)
    }
}

#[derive(Default)]
struct Issuer {
    holds: Cell<usize>,
}

impl InstalledWriterIssuer for Issuer {
    fn hold(&self, expected: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
        self.holds.set(self.holds.get() + 1);
        Ok(Box::new(Lease(LeasePin {
            assignment: *expected,
            lease: [41; 16],
            generation: 42,
        })))
    }
}

#[derive(Default)]
struct Allocator {
    holds: Cell<usize>,
}

impl AllocatorIssuer for Allocator {
    fn hold(&self, _: AllocatorPin) -> Result<Box<dyn AllocatorPermit + '_>, NativeRefusal> {
        self.holds.set(self.holds.get() + 1);
        Err(UNKNOWN)
    }
}

struct Tree {
    _root: tempfile::TempDir,
    workspace: File,
    anchor: File,
    runtime: File,
    outer: File,
}

fn tree() -> Tree {
    let root = tempfile::tempdir().unwrap();
    for name in ["work", "work/claim", "work/run", "outer"] {
        std::fs::create_dir(root.path().join(name)).unwrap();
    }
    let open = |name: &str| File::open(root.path().join(name)).unwrap();
    Tree {
        workspace: open("work"),
        anchor: open("work/claim"),
        runtime: open("work/run"),
        outer: open("outer"),
        _root: root,
    }
}

fn roles(tree: &Tree) -> PinnedRoles<'_> {
    PinnedRoles {
        workspace: tree.workspace.as_fd(),
        anchor_name: c"claim",
        anchor: tree.anchor.as_fd(),
        runtime: Some((c"run", tree.runtime.as_fd())),
        outer: tree.outer.as_fd(),
    }
}

fn profile() -> StorageProfile {
    let assignment = assignment();
    StorageProfile {
        enrollment: assignment.enrollment,
        scope: assignment.scope,
        limits: assignment.limits,
        obligated_bytes: 1 << 20,
        metadata_floor: 64 << 20,
    }
}

#[test]
fn a_missing_allocator_producer_holds_lh03_closed_without_any_effect() {
    let tree = tree();
    let issuer = Issuer::default();
    assert_eq!(
        StorageFactory::open(&profile(), roles(&tree), &issuer, None).err(),
        Some(Closed::AllocatorUnavailable)
    );
    assert_eq!(issuer.holds.get(), 0);
}

#[test]
fn factory_accepts_only_pinned_single_component_roles_and_a_complete_profile() {
    let tree = tree();
    let issuer = Issuer::default();
    let allocator = Allocator::default();
    for name in [c"..", c"../static", c"backups/one", c""] {
        let named = PinnedRoles {
            anchor_name: name,
            ..roles(&tree)
        };
        assert_eq!(
            StorageFactory::open(&profile(), named, &issuer, Some(&allocator)).err(),
            Some(Closed::Roles)
        );
    }
    let aliased = PinnedRoles {
        runtime: Some((c"claim", tree.runtime.as_fd())),
        ..roles(&tree)
    };
    assert_eq!(
        StorageFactory::open(&profile(), aliased, &issuer, Some(&allocator)).err(),
        Some(Closed::Roles)
    );
    let floorless = StorageProfile {
        metadata_floor: 0,
        ..profile()
    };
    assert_eq!(
        StorageFactory::open(&floorless, roles(&tree), &issuer, Some(&allocator)).err(),
        Some(Closed::Profile)
    );
    assert_eq!((issuer.holds.get(), allocator.holds.get()), (0, 0));
}

#[test]
fn authority_rebuilds_from_pinned_inputs_and_refuses_an_unenrolled_outer() {
    let tree = tree();
    let issuer = Issuer::default();
    let allocator = Allocator::default();
    let factory =
        StorageFactory::open(&profile(), roles(&tree), &issuer, Some(&allocator)).unwrap();
    assert!(factory.authority(None).is_ok());
    let authority = factory.authority(Some(ALLOCATION)).unwrap();
    // The supervisor is asked only after the workspace lock is held, and an
    // outer descriptor that is not the enrolled one refuses before any
    // allocator permit is requested.
    assert!(authority.lock().is_err());
    assert_eq!((issuer.holds.get(), allocator.holds.get()), (1, 0));

    let primary_claim = StorageProfile {
        scope: ClaimScope {
            gid: profile().enrollment.primary_gid,
            ..profile().scope
        },
        ..profile()
    };
    let factory =
        StorageFactory::open(&primary_claim, roles(&tree), &issuer, Some(&allocator)).unwrap();
    assert!(factory.authority(None).is_err());
}

#[test]
fn allocator_qualification_never_issues_from_a_non_btrfs_outer() {
    let tree = tree();
    let issuer = Issuer::default();
    let allocator = Allocator::default();
    let mut profile = profile();
    // Pin the real outer identity so only the producer path can refuse.
    profile.enrollment.outer = directory_identity(tree.outer.as_fd()).unwrap();
    let factory = StorageFactory::open(&profile, roles(&tree), &issuer, Some(&allocator)).unwrap();
    assert_eq!(
        factory.qualify_allocator(),
        Err(Closed::AllocatorUnavailable)
    );
    assert_eq!(allocator.holds.get(), 0);
}

fn sample() -> MetadataObservation {
    MetadataObservation {
        fsid: [17; 16],
        profile: 32,
        total: 10_000,
        used: 1_000,
        reserved: 200,
        pinned: 100,
        read_only: 50,
        zone_unusable: 20,
        may_use: 1_000,
        ungranted_demand: 250,
        global_target: 1_000,
        global_funded: 900,
        captured: Instant::now(),
        maintenance: Maintenance::Excluded,
    }
}

#[test]
fn allocator_headroom_subtracts_every_charge_reserve_and_obligation() {
    // 10_000 - (1_000 + 200 + 100 + 50 + 20 + 1_000 + 250 + 100 unfunded)
    assert_eq!(allocator_headroom(&sample(), 0), Some(7_280));
    assert_eq!(allocator_headroom(&sample(), 7_280), Some(0));
    assert_eq!(allocator_headroom(&sample(), 7_281), None);
    let unexcluded = MetadataObservation {
        maintenance: Maintenance::Unqualified,
        ..sample()
    };
    assert_eq!(allocator_headroom(&unexcluded, 0), None);
    let overfunded = MetadataObservation {
        global_funded: 1_001,
        may_use: 1_000,
        ..sample()
    };
    assert_eq!(allocator_headroom(&overfunded, 0), None);
    let overflow = MetadataObservation {
        used: u64::MAX,
        ..sample()
    };
    assert_eq!(allocator_headroom(&overflow, 0), None);
}

#[derive(Default)]
struct Limits {
    reads: Cell<usize>,
}

impl EnforcedGroupQuota for Limits {
    fn read_limits(&self, pin: &LeasePin, _: BorrowedFd<'_>) -> Result<QuotaLimits, Denied> {
        self.reads.set(self.reads.get() + 1);
        Ok(pin.assignment.limits)
    }
}

#[test]
fn quota_view_must_be_a_separate_read_only_ext4_mount_before_any_readback() {
    let temp = tempfile::tempdir().unwrap();
    let directory = File::open(temp.path()).unwrap();
    let path_only: OwnedFd = unix_ffi::openat(
        directory.as_fd(),
        c".",
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .unwrap();
    let mut held = assignment();
    held.enrollment.workspace = directory_identity(directory.as_fd()).unwrap();
    let pin = LeasePin {
        assignment: held,
        lease: [41; 16],
        generation: 42,
    };
    let limits = Limits::default();
    for view in [path_only.as_fd(), directory.as_fd()] {
        assert!(require_view(view, &held.enrollment).is_err());
        let (socket, _peer) = UnixDatagram::pair().unwrap();
        assert!(QuotaEndpoint::open(&pin, &[0x5a; 32], view, &limits, socket).is_err());
    }
    assert_eq!(limits.reads.get(), 0);
}

#[test]
fn the_observer_view_names_the_workspace_inode_through_another_mount() {
    let workspace = assignment().enrollment.workspace;
    let view = DirectoryIdentity {
        mount: workspace.mount + 7,
        ..workspace
    };
    assert!(separate_view(view, workspace));
    // The writer's own mount is never an observer view, even if read-only.
    assert!(!separate_view(workspace, workspace));
    for other in [
        DirectoryIdentity {
            inode: workspace.inode + 1,
            ..view
        },
        DirectoryIdentity {
            device: (7, 21),
            ..view
        },
    ] {
        assert!(!separate_view(other, workspace));
    }
}

fn superblock(ro_compat: u32, group_inode: u32) -> [u8; SUPERBLOCK_BYTES] {
    let mut bytes = [0; SUPERBLOCK_BYTES];
    bytes[0x38..0x3a].copy_from_slice(&0xef53_u16.to_le_bytes());
    bytes[0x64..0x68].copy_from_slice(&ro_compat.to_le_bytes());
    bytes[0x68..0x78].copy_from_slice(&[0x15; 16]);
    bytes[0x244..0x248].copy_from_slice(&group_inode.to_le_bytes());
    bytes
}

#[test]
fn superblock_requires_magic_uuid_verity_and_an_enabled_group_quota_inode() {
    let both = parse_superblock(&superblock(0x8100, 12)).unwrap();
    assert_eq!(both.uuid, [0x15; 16]);
    assert_eq!(both.features, Features::VERITY.with(Features::GROUP_QUOTA));
    let no_inode = parse_superblock(&superblock(0x8100, 0)).unwrap();
    assert_eq!(no_inode.features, Features::VERITY);
    let no_verity = parse_superblock(&superblock(0x100, 12)).unwrap();
    assert_eq!(no_verity.features, Features::GROUP_QUOTA);

    let mut bad_magic = superblock(0x8100, 12);
    bad_magic[0x38] = 0;
    assert!(parse_superblock(&bad_magic).is_err());
    let mut no_uuid = superblock(0x8100, 12);
    no_uuid[0x68..0x78].fill(0);
    assert!(parse_superblock(&no_uuid).is_err());
}
