use super::*;
use std::{cell::Cell, time::Duration};

const BLOCK: u64 = 4096;
const WORKSPACE: DirectoryIdentity = DirectoryIdentity {
    mount: 1,
    device: (7, 1),
    inode: 2,
};
const OUTER: DirectoryIdentity = DirectoryIdentity {
    mount: 2,
    device: (8, 1),
    inode: 30,
};

fn scope() -> FilesystemScope {
    FilesystemScope {
        workspace: WORKSPACE,
        outer: OUTER,
        filesystem_bytes: NonZeroU64::new(64 * BLOCK).unwrap(),
        workspace_inode_floor: NonZeroU64::new(8).unwrap(),
    }
}

fn policy() -> VmPolicy {
    VmPolicy {
        disk_cap: 64 * BLOCK,
        free_floor: 30 * BLOCK,
        ..VmPolicy::default()
    }
}

struct Fixture {
    workspace: Cell<Option<DirectoryIdentity>>,
    outer: Cell<Option<DirectoryIdentity>>,
    workspace_space: Option<Counters>,
    outer_space: Option<Counters>,
    outer_btrfs: Result<bool, NativeRefusal>,
    fs_type_reads: Cell<u8>,
    replace_workspace_during_read: Option<DirectoryIdentity>,
    counter_reads: Cell<u8>,
}

impl Fixture {
    fn new() -> Self {
        let workspace = Counters {
            fragment_bytes: BLOCK,
            blocks: 64,
            blocks_free: 30,
            blocks_available: 18,
            inodes: 128,
            inodes_free: 10,
            inodes_available: 8,
            read_only: false,
        };
        Self {
            workspace: Cell::new(Some(WORKSPACE)),
            outer: Cell::new(Some(OUTER)),
            workspace_space: Some(workspace),
            outer_space: Some(Counters {
                blocks: 256,
                blocks_free: 72,
                blocks_available: 60,
                ..workspace
            }),
            replace_workspace_during_read: None,
            outer_btrfs: Ok(false),
            fs_type_reads: Cell::new(0),
            counter_reads: Cell::new(0),
        }
    }

    fn capacity(
        &self,
        scope: FilesystemScope,
        policy: VmPolicy,
    ) -> Result<Capacity, NativeRefusal> {
        let now = Instant::now();
        Sample::read(self, scope, now)?.capacity(self, policy, || now)
    }
}

impl HeldDirectories for Fixture {
    fn identity(&self, directory: Directory) -> Result<DirectoryIdentity, NativeRefusal> {
        match directory {
            Directory::Workspace => self.workspace.get(),
            Directory::Outer => self.outer.get(),
        }
        .ok_or(UNKNOWN)
    }

    fn counters(&self, directory: Directory) -> Result<Counters, NativeRefusal> {
        self.counter_reads.set(self.counter_reads.get() + 1);
        match directory {
            Directory::Workspace => self.workspace_space,
            Directory::Outer => {
                if let Some(replacement) = self.replace_workspace_during_read {
                    self.workspace.set(Some(replacement));
                }
                self.outer_space
            }
        }
        .ok_or(UNKNOWN)
    }
    fn outer_is_btrfs(&self) -> Result<bool, NativeRefusal> {
        self.fs_type_reads.set(self.fs_type_reads.get() + 1);
        self.outer_btrfs
    }
}

#[test]
fn applies_each_bound_with_non_root_available_blocks_and_actual_used_bytes() {
    let mut fixture = Fixture::new();
    let inner_limited = fixture.capacity(scope(), policy()).unwrap();
    assert_eq!(inner_limited.free_bytes, 48 * BLOCK);
    assert_eq!(inner_limited.managed_bytes, 34 * BLOCK);

    fixture.outer_space.as_mut().unwrap().blocks_available = 42;
    let outer_limited = fixture.capacity(scope(), policy()).unwrap();
    assert_eq!(outer_limited.free_bytes, 42 * BLOCK);
    assert_eq!(outer_limited.managed_bytes, 34 * BLOCK);

    let workspace = fixture.workspace_space.as_mut().unwrap();
    workspace.blocks_free = 0;
    workspace.blocks_available = 0;
    let full = fixture.capacity(scope(), policy()).unwrap();
    assert_eq!(full.free_bytes, policy().free_floor);
    assert_eq!(full.managed_bytes, 64 * BLOCK);
    fixture.outer_space.as_mut().unwrap().blocks_available = 0;
    assert_eq!(fixture.capacity(scope(), policy()).unwrap().free_bytes, 0);
}

#[test]
fn checks_exact_byte_pin_and_separate_aggregate_policy_limit() {
    let fixture = Fixture::new();
    for bytes in [64 * BLOCK - 1, 64 * BLOCK + 1] {
        let mut scope = scope();
        scope.filesystem_bytes = NonZeroU64::new(bytes).unwrap();
        assert!(matches!(fixture.capacity(scope, policy()), Err(UNKNOWN)));
    }
    let mut policy = policy();
    policy.disk_cap -= 1;
    assert!(matches!(fixture.capacity(scope(), policy), Err(UNKNOWN)));
    policy.disk_cap += 1;
    policy.free_floor = u64::MAX;
    assert!(matches!(fixture.capacity(scope(), policy), Err(UNKNOWN)));
}

#[test]
fn missing_or_inconsistent_counters_cannot_qualify_either_filesystem() {
    type Mutation = (&'static str, fn(&mut Counters));
    let cases: [Mutation; 10] = [
        ("unknown fragment size", |c| c.fragment_bytes = 0),
        ("unknown total blocks", |c| c.blocks = 0),
        ("overflow", |c| c.fragment_bytes = u64::MAX),
        ("invalid free blocks", |c| c.blocks_free = c.blocks + 1),
        ("invalid available blocks", |c| {
            c.blocks_available = c.blocks_free + 1;
        }),
        ("zero inode counts", |c| {
            c.inodes = 0;
            c.inodes_free = 0;
            c.inodes_available = 0;
        }),
        ("unavailable inode counts", |c| {
            c.inodes = u64::MAX;
            c.inodes_free = u64::MAX;
            c.inodes_available = u64::MAX;
        }),
        ("invalid free inodes", |c| c.inodes_free = c.inodes + 1),
        ("invalid available inodes", |c| {
            c.inodes_available = c.inodes_free + 1;
        }),
        ("read-only mount", |c| c.read_only = true),
    ];
    for directory in [Directory::Workspace, Directory::Outer] {
        let mut fixture = Fixture::new();
        let counters = |fixture: &mut Fixture, sample| match directory {
            Directory::Workspace => fixture.workspace_space = sample,
            Directory::Outer => fixture.outer_space = sample,
        };
        let baseline = if directory == Directory::Workspace {
            fixture.workspace_space.unwrap()
        } else {
            fixture.outer_space.unwrap()
        };
        counters(&mut fixture, None);
        assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
        for (case, mutate) in cases {
            let mut invalid = baseline;
            mutate(&mut invalid);
            counters(&mut fixture, Some(invalid));
            assert!(
                matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)),
                "{case}"
            );
        }
    }
}

#[test]
fn enforces_the_workspace_inode_floor_using_available_inodes() {
    let mut fixture = Fixture::new();
    assert!(fixture.capacity(scope(), policy()).is_ok());
    fixture.workspace_space.as_mut().unwrap().inodes_available -= 1;
    assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
}

#[test]
fn requires_the_agreed_directories_before_reading_capacity() {
    let fixture = Fixture::new();
    for replacement in [
        None,
        Some(DirectoryIdentity {
            mount: 3,
            ..WORKSPACE
        }),
        Some(DirectoryIdentity {
            device: (7, 2),
            ..WORKSPACE
        }),
        Some(DirectoryIdentity {
            inode: 3,
            ..WORKSPACE
        }),
    ] {
        fixture.workspace.set(replacement);
        assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
    }
    fixture.workspace.set(Some(WORKSPACE));
    fixture.outer.set(None);
    assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
    for outer in [
        DirectoryIdentity {
            mount: WORKSPACE.mount,
            ..OUTER
        },
        DirectoryIdentity {
            device: WORKSPACE.device,
            ..OUTER
        },
    ] {
        fixture.outer.set(Some(outer));
        assert!(matches!(
            fixture.capacity(FilesystemScope { outer, ..scope() }, policy()),
            Err(UNKNOWN)
        ));
    }
    assert_eq!(fixture.counter_reads.get(), 0);
}

#[test]
fn rejects_rebinding_during_sampling_and_before_capacity_is_used() {
    let mut fixture = Fixture::new();
    let now = Instant::now();
    fixture.replace_workspace_during_read = Some(DirectoryIdentity {
        mount: 3,
        ..WORKSPACE
    });
    let sample = Sample::read(&fixture, scope(), now).unwrap();
    assert!(matches!(
        sample.capacity(&fixture, policy(), || now),
        Err(UNKNOWN)
    ));
    fixture.workspace.set(Some(WORKSPACE));
    fixture.replace_workspace_during_read = None;
    let sample = Sample::read(&fixture, scope(), now).unwrap();
    fixture
        .outer
        .set(Some(DirectoryIdentity { mount: 4, ..OUTER }));
    assert!(matches!(
        sample.capacity(&fixture, policy(), || now),
        Err(UNKNOWN)
    ));
}

#[test]
fn measures_freshness_from_the_start_of_sampling_until_use() {
    let fixture = Fixture::new();
    let start = Instant::now();
    let sample = Sample::read(&fixture, scope(), start).unwrap();
    let deadline = start + runtime::FRESHNESS;
    let tick = Duration::from_nanos(1);
    assert!(sample.capacity(&fixture, policy(), || deadline).is_ok());
    for invalid in [deadline + tick, start.checked_sub(tick).unwrap()] {
        assert!(matches!(
            sample.capacity(&fixture, policy(), || invalid),
            Err(UNKNOWN)
        ));
    }
}

#[test]
fn zero_inodes_are_only_byte_reserve_evidence_on_the_held_btrfs_outer() {
    let mut fixture = Fixture::new();
    fixture.outer_btrfs = Ok(true);
    let finite = fixture.capacity(scope(), policy()).unwrap();
    assert_eq!(fixture.fs_type_reads.get(), 0);
    let mut dynamic = fixture.outer_space.unwrap();
    dynamic.inodes = 0;
    dynamic.inodes_free = 0;
    dynamic.inodes_available = 0;
    fixture.outer_space = Some(dynamic);

    let btrfs = fixture.capacity(scope(), policy()).unwrap();
    assert_eq!(btrfs.free_bytes, finite.free_bytes);
    assert_eq!(btrfs.managed_bytes, finite.managed_bytes);
    assert_eq!(fixture.fs_type_reads.get(), 1);

    for proof in [Ok(false), Err(UNKNOWN)] {
        fixture.outer_btrfs = proof;
        assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
    }

    fixture.outer_btrfs = Ok(true);
    for malformed in [
        Counters {
            inodes_free: 1,
            ..dynamic
        },
        Counters {
            inodes_available: 1,
            ..dynamic
        },
        Counters {
            inodes: u64::MAX,
            ..dynamic
        },
        Counters {
            read_only: true,
            ..dynamic
        },
        Counters {
            blocks_available: dynamic.blocks_free + 1,
            ..dynamic
        },
    ] {
        fixture.outer_space = Some(malformed);
        assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
    }

    fixture.outer_space = Some(dynamic);
    fixture.workspace_space = Some(dynamic);
    let probe_count = fixture.fs_type_reads.get();
    assert!(matches!(fixture.capacity(scope(), policy()), Err(UNKNOWN)));
    assert_eq!(fixture.fs_type_reads.get(), probe_count);
}
