#![forbid(unsafe_code)]

use super::*;
use crate::{
    store::vm::linux_test::{ReleaseOwner, ReleaseRoute},
    vm::linux_storage::{
        clone::writer::{ClaimScope, ObjectIdentity},
        native::effects::owner_authority::contract::{EnrollmentPin, QuotaLimits, WorkerRelease},
    },
};
use std::{cell::RefCell, fs::File, os::fd::AsFd};

pub(in crate::vm::linux_storage) const ALLOCATION: Allocation = Allocation {
    operation: [21; 16],
    generation: [22; 16],
    activity: 23,
    vars: [24; 16],
    key: [25; 16],
};

/// An admission-phase assignment for the fixed fixture enrollment.
pub(in crate::vm::linux_storage) fn assignment() -> Assignment {
    Assignment {
        enrollment: EnrollmentPin {
            binding: [10; 32],
            journal: [11; 32],
            issuer: [12; 16],
            invocation: [13; 16],
            boot: [14; 16],
            workspace: DirectoryIdentity {
                mount: 90,
                device: (7, 20),
                inode: 2,
            },
            outer: DirectoryIdentity {
                mount: 91,
                device: (0, 21),
                inode: 256,
            },
            outer_fsid: [17; 16],
            metadata_profile: 32,
            ext4_uuid: [15; 16],
            workspace_incarnation: [16; 16],
            owner: 1000,
            primary_gid: 1001,
        },
        allocation: None,
        scope: ClaimScope {
            id: [31; 16],
            gid: 1020,
            anchor: [32; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        },
        limits: QuotaLimits {
            objects: 5,
            bytes: 16_384,
        },
    }
}

pub(in crate::vm::linux_storage) fn pin(assignment: &Assignment) -> LeasePin {
    LeasePin {
        assignment: *assignment,
        lease: [41; 16],
        generation: 42,
    }
}

fn facts() -> GrantFacts {
    GrantFacts {
        unlinked_bytes: 0,
        reserved_bytes: 0,
        live_inodes: 1,
        peak: ClaimAllocation {
            live_objects: 4,
            charged_bytes: 12_288,
        },
        legacy_mounts: [30, 31],
        backing: [44; 16],
    }
}

pub(in crate::vm::linux_storage) fn live() -> VolumeFacts {
    let enrollment = assignment().enrollment;
    VolumeFacts {
        workspace: enrollment.workspace,
        outer: enrollment.outer,
        legacy_mounts: [30, 31],
        ext4_uuid: enrollment.ext4_uuid,
        outer_fsid: enrollment.outer_fsid,
        backing: [44; 16],
        backing_bytes: INNER_CEILING,
        features: Features::REQUIRED,
        outer_available: OUTER_RESERVE,
        state_available: STATE_RESERVE,
        inodes_available: INODE_RESERVE + 4,
    }
}

#[test]
fn volume_must_match_the_grant_and_keep_reserves_after_peak_charges() {
    let assignment = assignment();
    let facts = facts();
    assert!(require_volume(&live(), &assignment, &facts).is_ok());
    for missing in Features::each_required() {
        let observed = VolumeFacts {
            features: Features::REQUIRED.without(missing),
            ..live()
        };
        assert!(require_volume(&observed, &assignment, &facts).is_err());
    }
    let drifts: [fn(&mut VolumeFacts); 9] = [
        |v| v.backing_bytes = INNER_CEILING - 512,
        |v| v.outer_available = OUTER_RESERVE - 1,
        |v| v.state_available = STATE_RESERVE - 1,
        |v| v.inodes_available = INODE_RESERVE + 3,
        |v| v.legacy_mounts = [30, 32],
        |v| v.backing = [45; 16],
        |v| v.ext4_uuid = [0x16; 16],
        |v| v.outer_fsid = [0x18; 16],
        |v| v.workspace.mount = 92,
    ];
    for drift in drifts {
        let mut observed = live();
        drift(&mut observed);
        assert!(require_volume(&observed, &assignment, &facts).is_err());
    }
    // Two charges already exist, so only two peak objects remain to reserve.
    let charged = GrantFacts {
        live_inodes: 3,
        ..facts
    };
    let tight = VolumeFacts {
        inodes_available: INODE_RESERVE + 2,
        ..live()
    };
    assert!(require_volume(&tight, &assignment, &charged).is_ok());
    assert!(require_volume(&tight, &assignment, &facts).is_err());
}

#[test]
fn grant_facts_refuse_impossible_peaks_and_hidden_charges() {
    let assignment = assignment();
    assert!(facts().require(&assignment).is_ok());
    let bad: [fn(&mut GrantFacts); 7] = [
        |f| f.peak.live_objects = 5,
        |f| f.peak.charged_bytes = 12_289,
        |f| (f.unlinked_bytes, f.reserved_bytes) = (8192, 4097),
        |f| f.live_inodes = 0,
        |f| f.live_inodes = 6,
        |f| f.legacy_mounts = [30, 30],
        |f| f.backing = [0; 16],
    ];
    for change in bad {
        let mut facts = facts();
        change(&mut facts);
        assert!(facts.require(&assignment).is_err());
    }
}

#[test]
fn every_protected_role_has_one_exact_owner_type_and_mode() {
    let assignment = assignment();
    let dir = libc::S_IFDIR;
    let file = libc::S_IFREG;
    let accepted = [
        (ModeRole::Anchor, 0, 1020, dir | 0o2770, 2),
        (ModeRole::Slot, 1000, 1020, dir | 0o2700, 2),
        (ModeRole::WritableLeaf, 1000, 1020, file | 0o600, 1),
        (ModeRole::CompletedSeed, 1000, 1020, file | 0o400, 1),
        (ModeRole::Private, 1000, 1001, dir | 0o700, 2),
    ];
    for (role, uid, gid, mode, links) in accepted {
        assert!(role.check(&assignment, uid, gid, mode, links).is_ok());
        for (uid, gid, mode, links) in [
            (uid + 1, gid, mode, links),
            (uid, gid + 1, mode, links),
            (uid, gid, mode ^ 0o020, links),
            (uid, gid, mode ^ 0o4000, links),
            (uid, gid, (mode & 0o7777) | libc::S_IFLNK, links),
            (uid, gid, mode, 0),
        ] {
            assert!(role.check(&assignment, uid, gid, mode, links).is_err());
        }
    }
    // A writable seed or a hard-linked leaf is not a completed member.
    assert!(
        ModeRole::CompletedSeed
            .check(&assignment, 1000, 1020, file | 0o600, 1)
            .is_err()
    );
    assert!(
        ModeRole::WritableLeaf
            .check(&assignment, 1000, 1020, file | 0o600, 2)
            .is_err()
    );
}

#[test]
fn private_recheck_reads_the_live_descriptor_not_a_cached_mode() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let held = File::open(temp.path()).unwrap();
    let stat = unix_ffi::fstat(held.as_fd()).unwrap();
    let mut assignment = assignment();
    assignment.enrollment.owner = stat.st_uid;
    assignment.enrollment.primary_gid = stat.st_gid;
    assert!(ModeRole::Private.recheck(&assignment, held.as_fd()).is_ok());
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(
        ModeRole::Private
            .recheck(&assignment, held.as_fd())
            .is_err()
    );
}

struct Journal {
    granted: Cell<LeasePin>,
    current: Cell<LeasePin>,
    facts: Cell<GrantFacts>,
    bound: Cell<Option<LeasePin>>,
    readback: Cell<LeasePin>,
    named_socket: RefCell<Option<tempfile::TempDir>>,
    binds: Cell<usize>,
    peers: RefCell<Vec<UnixDatagram>>,
}

impl Journal {
    fn new() -> Self {
        let pin = pin(&assignment());
        Self {
            granted: Cell::new(pin),
            current: Cell::new(pin),
            facts: Cell::new(facts()),
            bound: Cell::new(None),
            readback: Cell::new(pin),
            named_socket: RefCell::new(None),
            binds: Cell::new(0),
            peers: RefCell::new(Vec::new()),
        }
    }

    fn channel(&self) -> QuotaChannel {
        if let Some(dir) = self.named_socket.borrow().as_ref() {
            let socket = UnixDatagram::bind(dir.path().join("quota")).unwrap();
            return QuotaChannel {
                key: [0x5a; 32],
                socket,
            };
        }
        let (socket, peer) = UnixDatagram::pair().unwrap();
        self.peers.borrow_mut().push(peer);
        QuotaChannel {
            key: [0x5a; 32],
            socket,
        }
    }
}

impl SupervisorJournal for Journal {
    fn grant(&self, _: &Assignment) -> Result<Grant, Denied> {
        Ok(Grant {
            pin: self.granted.get(),
            facts: self.facts.get(),
            quota: self.channel(),
        })
    }

    fn current(&self, _: Id) -> Result<(LeasePin, GrantFacts), Denied> {
        Ok((self.current.get(), self.facts.get()))
    }

    fn bind(&self, _: Id, _: WriterEpoch, _: Allocation) -> Result<Grant, Denied> {
        self.binds.set(self.binds.get() + 1);
        let pin = self.bound.get().ok_or(UNCONFIRMED)?;
        self.current.set(pin);
        self.readback.set(pin);
        Ok(Grant {
            pin,
            facts: self.facts.get(),
            quota: self.channel(),
        })
    }

    fn released(&self, _: Id) -> Result<Released, Denied> {
        Ok(Released {
            pin: self.readback.get(),
            worker: WorkerRelease::NeverLaunched,
            owner: None,
        })
    }

    fn disposal_intent(&self, _: Id) -> Result<DisposalIntent, Denied> {
        Ok(DisposalIntent {
            pin: self.readback.get(),
            owner: ReleaseOwner {
                activity: 1,
                route: ReleaseRoute::Staging,
                boot: None,
            },
            object: ObjectIdentity([7; 16]),
        })
    }

    fn prior_boot(&self, _: Id) -> Result<PriorBoot, Denied> {
        let pin = self.readback.get();
        Ok(PriorBoot {
            pin,
            boot: [9; 16],
            journal: pin.assignment.enrollment.journal,
            ext4_uuid: pin.assignment.enrollment.ext4_uuid,
        })
    }
}

struct Volume {
    facts: Cell<VolumeFacts>,
    observed: Cell<usize>,
}

impl VolumeProbe for Volume {
    fn observe(&self) -> Result<VolumeFacts, Denied> {
        self.observed.set(self.observed.get() + 1);
        Ok(self.facts.get())
    }
}

fn volume_probe() -> Volume {
    Volume {
        facts: Cell::new(live()),
        observed: Cell::new(0),
    }
}

const EPOCH: WriterEpoch = WriterEpoch {
    binding: [10; 32],
    number: 3,
};

fn bound_pin() -> LeasePin {
    pin(&Assignment {
        allocation: Some(ALLOCATION),
        ..assignment()
    })
}

#[test]
fn bind_switches_the_held_lease_to_its_exact_allocation_once() {
    let journal = Journal::new();
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    let lease = issuer.hold(&assignment()).unwrap();
    assert_eq!(lease.check().unwrap(), pin(&assignment()));
    assert!(lease.observer().is_ok());

    journal.bound.set(Some(bound_pin()));
    assert_eq!(lease.bind(EPOCH, ALLOCATION).unwrap(), bound_pin());
    assert_eq!(lease.check().unwrap(), bound_pin());
    assert!(lease.observer().is_ok());
    assert!(lease.bind(EPOCH, ALLOCATION).is_err());
    assert_eq!(journal.binds.get(), 1);
    assert!(lease.check().is_err());
}

#[test]
fn a_foreign_epoch_or_lease_never_binds_and_spends_the_grant() {
    let journal = Journal::new();
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    let lease = issuer.hold(&assignment()).unwrap();
    let foreign = WriterEpoch {
        binding: [99; 32],
        ..EPOCH
    };
    assert!(lease.bind(foreign, ALLOCATION).is_err());
    assert_eq!(journal.binds.get(), 0);
    assert!(lease.check().is_err());

    journal.current.set(pin(&assignment()));
    let lease = issuer.hold(&assignment()).unwrap();
    let other = LeasePin {
        lease: [77; 16],
        ..bound_pin()
    };
    journal.bound.set(Some(other));
    assert!(lease.bind(EPOCH, ALLOCATION).is_err());
    assert!(lease.observer().is_err());
}

#[test]
fn revalidation_drift_invalidates_the_lease_permanently() {
    let journal = Journal::new();
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    let lease = issuer.hold(&assignment()).unwrap();
    let held = pin(&assignment());
    journal.current.set(LeasePin {
        generation: held.generation + 1,
        ..held
    });
    assert!(lease.check().is_err());
    journal.current.set(held);
    assert!(lease.check().is_err());
    assert!(lease.released().is_err());
    assert!(lease.observer().is_err());

    let lease = issuer.hold(&assignment()).unwrap();
    volume.facts.set(VolumeFacts {
        features: Features::REQUIRED.without(Features::NOEXEC),
        ..live()
    });
    assert!(lease.check().is_err());
    volume.facts.set(live());
    assert!(lease.check().is_err());
}

#[test]
fn readbacks_must_name_the_held_lease() {
    let journal = Journal::new();
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    let lease = issuer.hold(&assignment()).unwrap();
    assert!(lease.released().is_ok());
    assert!(lease.disposal_intent().is_ok());
    assert!(lease.prior_boot().is_ok());
    journal.readback.set(LeasePin {
        lease: [78; 16],
        ..pin(&assignment())
    });
    assert!(lease.prior_boot().is_err());
    journal.readback.set(pin(&assignment()));
    assert!(lease.released().is_err());
}

#[test]
fn grants_for_another_assignment_volume_or_named_socket_are_refused() {
    let journal = Journal::new();
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    journal.granted.set(bound_pin());
    assert!(issuer.hold(&assignment()).is_err());
    assert_eq!(volume.observed.get(), 0);

    journal.granted.set(pin(&assignment()));
    volume.facts.set(VolumeFacts {
        state_available: STATE_RESERVE - 1,
        ..live()
    });
    assert!(issuer.hold(&assignment()).is_err());

    volume.facts.set(live());
    *journal.named_socket.borrow_mut() = Some(tempfile::tempdir().unwrap());
    assert!(issuer.hold(&assignment()).is_err());
    *journal.named_socket.borrow_mut() = None;
    assert!(issuer.hold(&assignment()).is_ok());
}

#[test]
fn held_protected_descriptors_are_rechecked_on_every_check() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let held = File::open(temp.path()).unwrap();
    let stat = unix_ffi::fstat(held.as_fd()).unwrap();
    let mut owned = assignment();
    owned.enrollment.owner = stat.st_uid;
    owned.enrollment.primary_gid = stat.st_gid;
    let journal = Journal::new();
    journal.granted.set(pin(&owned));
    journal.current.set(pin(&owned));
    let volume = volume_probe();
    let modes = [(held.as_fd(), ModeRole::Private)];
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &modes,
    };
    let lease = issuer.hold(&owned).unwrap();
    assert!(lease.check().is_ok());
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(lease.check().is_err());
}

#[test]
fn a_lease_held_on_a_reserved_assignment_observes_through_its_grant_channel() {
    let journal = Journal::new();
    journal.granted.set(bound_pin());
    journal.current.set(bound_pin());
    journal.readback.set(bound_pin());
    let volume = volume_probe();
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &[],
    };
    let reserved = bound_pin().assignment;
    let lease = issuer.hold(&reserved).unwrap();
    assert_eq!(lease.check().unwrap(), bound_pin());
    assert!(lease.observer().is_ok());
    assert!(lease.released().is_ok());
    // A reserved lease can never be rebound to another allocation.
    assert!(lease.bind(EPOCH, ALLOCATION).is_err());
    assert_eq!(journal.binds.get(), 0);
}
