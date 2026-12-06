#![forbid(unsafe_code)]

use super::*;
use crate::store::vm::linux_test::BootRequest;

pub(in crate::vm::linux_storage) fn pin() -> LeasePin {
    let assignment = Assignment::new(
        EnrollmentPin {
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
        Some(Allocation {
            operation: [21; 16],
            generation: [22; 16],
            activity: 23,
            vars: [24; 16],
            key: [25; 16],
        }),
        ClaimScope {
            id: [31; 16],
            gid: 1020,
            anchor: [32; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        },
        QuotaLimits {
            objects: 5,
            bytes: 16_384,
        },
    )
    .unwrap();
    LeasePin {
        assignment,
        lease: [41; 16],
        generation: 42,
    }
}

#[test]
fn exact_reservation_and_group_are_required() {
    let pin = pin();
    let assignment = pin.assignment;
    let scope = assignment.scope;
    let allocation = assignment.allocation.unwrap();
    assert!(pin.require(&assignment).is_ok());
    assert!(assignment.require(allocation, scope).is_ok());

    for changed in [
        ClaimScope {
            gid: scope.gid + 1,
            ..scope
        },
        ClaimScope {
            anchor: [0xff; 16],
            ..scope
        },
        ClaimScope {
            baseline_bytes: 0,
            ..scope
        },
    ] {
        assert!(assignment.require(allocation, changed).is_err());
    }
    for changed in [
        Allocation {
            activity: allocation.activity + 1,
            ..allocation
        },
        Allocation {
            generation: [0xff; 16],
            ..allocation
        },
        Allocation {
            vars: allocation.key,
            ..allocation
        },
    ] {
        assert!(assignment.require(changed, scope).is_err());
    }
    assert!(
        Assignment::new(
            assignment.enrollment,
            Some(allocation),
            ClaimScope {
                gid: assignment.enrollment.primary_gid,
                ..scope
            },
            assignment.limits,
        )
        .is_err()
    );
}

#[test]
fn modes_and_protected_identities_are_exact() {
    assert!(directory_mode(1000, 1001, 0o40_700, 2, 1000, 1001, 0o700).is_ok());
    assert!(directory_mode(0, 1020, 0o42_770, 2, 0, 1020, 0o2770).is_ok());
    for (uid, gid, mode, links) in [
        (0, 1020, 0o40_770, 2),
        (0, 1020, 0o42_777, 2),
        (1, 1020, 0o42_770, 2),
        (0, 1021, 0o42_770, 2),
        (0, 1020, 0o42_770, 0),
    ] {
        assert!(directory_mode(uid, gid, mode, links, 0, 1020, 0o2770).is_err());
    }
}

#[test]
fn group_limits_must_fit_the_full_reservation_after_infrastructure() {
    let Assignment { scope, limits, .. } = pin().assignment;
    let bytes = limits.bytes - scope.baseline_bytes;
    assert!(admission_reserves(4100, OUTER_RESERVE, 4));
    assert!(limits.check_headroom(scope, bytes, 4).is_ok());
    assert!(limits.check_headroom(scope, bytes + 1, 4).is_err());
    let limited = QuotaLimits {
        objects: scope.baseline_objects + 1,
        ..limits
    };
    assert!(limited.check_headroom(scope, bytes, 4).is_err());
    assert!(limited.check_headroom(scope, bytes, 1).is_ok());
}

#[test]
fn quota_keeps_reserved_bytes_and_unlinked_inodes_charged() {
    let assignment = pin().assignment;
    let (scope, limits) = (assignment.scope, assignment.limits);
    let baseline = ClaimAllocation {
        live_objects: scope.baseline_objects,
        charged_bytes: scope.baseline_bytes,
    };
    let reserved = ClaimAllocation {
        charged_bytes: 8192,
        ..baseline
    };
    let unlinked = ClaimAllocation {
        live_objects: 2,
        ..baseline
    };
    for (usage, objects, bytes) in [(baseline, 0, 0), (reserved, 0, 4096), (unlinked, 1, 0)] {
        limits.check_usage(scope, usage).unwrap();
        assert_eq!(
            usage.excluding(scope),
            Some(ClaimAllocation {
                live_objects: objects,
                charged_bytes: bytes
            }),
        );
    }
    for invalid in [
        ClaimAllocation {
            charged_bytes: limits.bytes + 1,
            ..baseline
        },
        ClaimAllocation {
            live_objects: limits.objects + 1,
            ..baseline
        },
        ClaimAllocation {
            live_objects: 0,
            ..baseline
        },
        ClaimAllocation {
            charged_bytes: 0,
            ..baseline
        },
    ] {
        assert!(limits.check_usage(scope, invalid).is_err());
    }
}

#[test]
fn release_binds_current_owner_and_exact_boot_worker_and_transport() {
    let pin = pin();
    let boot = BootEpoch {
        epoch: 1,
        request: BootRequest {
            operation: [51; 16],
            activity: 52,
            boot: [53; 16],
            worker: [54; 16],
            transport: [55; 16],
        },
    };
    let owner = ReleaseOwner {
        activity: 61,
        route: ReleaseRoute::Expiry,
        boot: Some(boot),
    };
    let evidence = Released {
        pin,
        worker: WorkerRelease::Reaped(boot),
        owner: Some(owner),
    };
    assert!(evidence.require(&pin, Some(owner)).is_ok());
    assert!(
        evidence
            .require(
                &LeasePin {
                    generation: pin.generation + 1,
                    ..pin
                },
                Some(owner)
            )
            .is_err()
    );
    for other in [
        ReleaseOwner {
            activity: owner.activity + 1,
            ..owner
        },
        ReleaseOwner {
            route: ReleaseRoute::Recovery,
            ..owner
        },
        ReleaseOwner {
            boot: None,
            ..owner
        },
        ReleaseOwner {
            boot: Some(BootEpoch {
                request: BootRequest {
                    transport: [0xff; 16],
                    ..boot.request
                },
                ..boot
            }),
            ..owner
        },
    ] {
        assert!(evidence.require(&pin, Some(other)).is_err());
    }
    assert!(
        Released {
            worker: WorkerRelease::NeverLaunched,
            ..evidence
        }
        .require(&pin, None)
        .is_err()
    );
    assert!(
        Released {
            owner: None,
            ..evidence
        }
        .require(&pin, None)
        .is_err()
    );
    assert!(
        Released {
            pin,
            owner: None,
            worker: WorkerRelease::NeverLaunched
        }
        .require(&pin, None)
        .is_ok()
    );
    for route in [ReleaseRoute::Staging, ReleaseRoute::Stop] {
        let inconsistent = ReleaseOwner {
            route,
            boot: None,
            ..owner
        };
        let released = Released {
            pin,
            owner: Some(inconsistent),
            worker: WorkerRelease::NeverLaunched,
        };
        assert_eq!(
            released.require(&pin, Some(inconsistent)).is_ok(),
            route == ReleaseRoute::Staging
        );
    }
}

#[test]
fn prior_boot_requires_exact_journal_filesystem_and_current_lease() {
    let pin = pin();
    let enrollment = pin.assignment.enrollment;
    let proof = PriorBoot {
        pin,
        boot: [0xfc; 16],
        journal: enrollment.journal,
        ext4_uuid: enrollment.ext4_uuid,
    };
    assert!(proof.require(&pin, proof.boot).is_ok());
    assert!(proof.require(&pin, [0xfd; 16]).is_err());
    for changed in [
        PriorBoot {
            boot: enrollment.boot,
            ..proof
        },
        PriorBoot {
            journal: [0xff; 32],
            ..proof
        },
        PriorBoot {
            ext4_uuid: [0xff; 16],
            ..proof
        },
        PriorBoot {
            pin: LeasePin {
                lease: [0xff; 16],
                ..pin
            },
            ..proof
        },
    ] {
        assert!(changed.require(&pin, proof.boot).is_err());
    }
}

#[test]
fn admission_budgets_the_full_preparation_inode_peak_and_outer_floor() {
    for remaining in 0..=4 {
        assert!(admission_reserves(4096 + remaining, 50 << 30, remaining));
        assert!(!admission_reserves(4095 + remaining, 50 << 30, remaining));
    }
    assert!(!admission_reserves(4100, (50 << 30) - 1, 4));
}

#[test]
fn unlink_requires_intent_for_the_exact_object_and_released_cleanup_owner() {
    let pin = pin();
    let owner = ReleaseOwner {
        activity: 70,
        route: ReleaseRoute::Staging,
        boot: None,
    };
    let object = ObjectIdentity([71; 16]);
    let intent = DisposalIntent { pin, owner, object };
    let release = Released {
        pin,
        worker: WorkerRelease::NeverLaunched,
        owner: Some(owner),
    };

    let confirmed = intent.require(&pin, object).unwrap();
    assert!(release.require(&pin, Some(confirmed)).is_ok());
    assert!(intent.require(&pin, ObjectIdentity([72; 16])).is_err());
    let replaced = ReleaseOwner {
        activity: 73,
        ..owner
    };
    assert!(
        Released {
            owner: Some(replaced),
            ..release
        }
        .require(&pin, Some(confirmed))
        .is_err()
    );
}
