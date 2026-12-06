//! Linux TEST storage evidence exercised through the portable VM admission
//! fixture. Identities are synthetic. The fixture has no native effects.

use super::*;
use arxd::vm::runtime::{self, FRESHNESS, NativeRefusal};

/// Opaque identity of a mount held throughout sampling and qualification.
#[derive(Clone, Copy, PartialEq, Eq)]
struct MountId(u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum StorageScope {
    Volume(MountId),
    HardQuota { mount: MountId, domain: u64 },
}

#[derive(Clone, Copy)]
struct HeldStorage {
    workspace: StorageScope,
    // The independently held backing mount attributed to this workspace.
    outer: MountId,
}

/// Evidence supplied only after verifying that the hard limit covers the
/// workspace's writable paths, including helper and staging output.
#[derive(Clone, Copy)]
struct QualifiedLimit {
    scope: StorageScope,
    bytes: u64,
}

#[derive(Clone, Copy)]
struct InnerSpace {
    scope: StorageScope,
    used_bytes: u64,
    available_bytes: u64,
}

#[derive(Clone, Copy)]
struct OuterSpace {
    mount: MountId,
    available_bytes: u64,
}

#[derive(Clone, Copy)]
struct StorageObservation {
    // Oldest capture time across the samples for this held storage.
    captured: Instant,
    limit: Option<QualifiedLimit>,
    inner: Option<InnerSpace>,
    outer: Option<OuterSpace>,
}

impl StorageObservation {
    fn capacity(self, held: HeldStorage, policy: VmPolicy, now: Instant) -> Option<Capacity> {
        runtime::fresh_observation(self.captured, now, NativeRefusal::DiskCeilingUnverified)
            .ok()?;
        let (limit, inner, outer) = (self.limit?, self.inner?, self.outer?);
        if limit.scope != held.workspace
            || inner.scope != held.workspace
            || outer.mount != held.outer
        {
            return None;
        }
        runtime::capacity(
            inner.used_bytes,
            inner.available_bytes,
            outer.available_bytes,
            limit.bytes,
            policy.disk_cap,
            policy.free_floor,
        )
        .ok()
    }
}

const WORKSPACE: MountId = MountId(1);
const OUTER: MountId = MountId(2);
const REBOUND: MountId = MountId(3);
const VOLUME: StorageScope = StorageScope::Volume(WORKSPACE);
const QUOTA: StorageScope = StorageScope::HardQuota {
    mount: WORKSPACE,
    domain: 1,
};
const CLAIM: DiskClaim = DiskClaim {
    images: MIB,
    metadata: MIB,
    staging: MIB,
};
// Golden plus the full clone claim (including staging), plus the state reserve.
const RESERVED: u64 = 4 * MIB + STATE_RESERVE;

fn observations(scope: StorageScope, now: Instant) -> (HeldStorage, StorageObservation) {
    let limit = 64 * MIB;
    (
        HeldStorage {
            workspace: scope,
            outer: OUTER,
        },
        StorageObservation {
            captured: now,
            limit: Some(QualifiedLimit {
                scope,
                bytes: limit,
            }),
            inner: Some(InnerSpace {
                scope,
                used_bytes: limit - RESERVED,
                available_bytes: RESERVED,
            }),
            outer: Some(OuterSpace {
                mount: OUTER,
                available_bytes: VmPolicy::default().free_floor + RESERVED,
            }),
        },
    )
}

fn admit_clone(
    f: &Fixture,
    held: HeldStorage,
    evidence: StorageObservation,
    vm: u8,
    claim: DiskClaim,
) -> Admission {
    let req = request(
        [vm; 16],
        u64::from(vm),
        Operation::Clone {
            template: TEMPLATE,
            lease_seconds: None,
        },
        claim,
    );
    let host = HostObservation {
        capacity: evidence.capacity(held, VmPolicy::default(), f.clock.now().monotonic),
        ..host()
    };
    f.controller.admit(&req, host, resources()).unwrap()
}

#[test]
fn volume_and_hard_quota_admit_when_both_space_bounds_are_exact() {
    for scope in [VOLUME, QUOTA] {
        let f = Fixture::sealed();
        f.clock.advance(FRESHNESS.as_secs());
        let now = f.clock.now().monotonic;
        let oldest = now.checked_sub(FRESHNESS).expect("five seconds before now");
        let (held, evidence) = observations(scope, oldest);
        admitted(admit_clone(&f, held, evidence, 2, CLAIM));
    }
}

#[test]
fn either_space_bound_can_refuse_even_with_aggregate_policy_headroom() {
    let f = Fixture::sealed();
    let (held, evidence) = observations(QUOTA, f.clock.now().monotonic);
    let mut inner_short = evidence;
    inner_short.inner.as_mut().unwrap().available_bytes -= 1;
    let mut outer_short = evidence;
    outer_short.outer.as_mut().unwrap().available_bytes -= 1;
    for (case, observed) in [
        ("inner quota short by one byte", inner_short),
        ("outer reserve short by one byte", outer_short),
    ] {
        let decision = admit_clone(&f, held, observed, 2, CLAIM);
        assert!(
            matches!(decision, Admission::Refused(Refusal::Disk)),
            "{case}: expected Disk, got {decision:?}"
        );
    }
    assert_eq!(
        scalar(f.dir.path(), "SELECT count(*) FROM vm_disk_claims"),
        0
    );
}

#[test]
fn missing_rebound_stale_or_future_evidence_cannot_reserve() {
    let f = Fixture::sealed();
    f.clock.advance(FRESHNESS.as_secs() + 1);
    let now = f.clock.now().monotonic;
    let stale = now
        .checked_sub(FRESHNESS + Duration::from_nanos(1))
        .expect("one nanosecond before the freshness window");
    let (held, evidence) = observations(QUOTA, now);
    let mut wrong_quota = evidence;
    wrong_quota.limit.as_mut().unwrap().scope = StorageScope::HardQuota {
        mount: WORKSPACE,
        domain: 2,
    };
    let mut wrong_mount = evidence;
    wrong_mount.inner.as_mut().unwrap().scope = StorageScope::HardQuota {
        mount: REBOUND,
        domain: 1,
    };
    let mut wrong_outer = evidence;
    wrong_outer.outer.as_mut().unwrap().mount = REBOUND;
    for (case, observed) in [
        (
            "missing hard limit",
            StorageObservation {
                limit: None,
                ..evidence
            },
        ),
        (
            "missing inner sample",
            StorageObservation {
                inner: None,
                ..evidence
            },
        ),
        (
            "missing outer sample",
            StorageObservation {
                outer: None,
                ..evidence
            },
        ),
        ("wrong quota domain", wrong_quota),
        ("rebound inner mount", wrong_mount),
        ("rebound outer mount", wrong_outer),
        (
            "one nanosecond too old",
            StorageObservation {
                captured: stale,
                ..evidence
            },
        ),
        (
            "one nanosecond in the future",
            StorageObservation {
                captured: now + Duration::from_nanos(1),
                ..evidence
            },
        ),
    ] {
        let decision = admit_clone(&f, held, observed, 2, CLAIM);
        assert!(
            matches!(decision, Admission::Refused(Refusal::UnknownHost)),
            "{case}: expected UnknownHost, got {decision:?}"
        );
    }
    assert_eq!(
        scalar(f.dir.path(), "SELECT count(*) FROM vm_disk_claims"),
        0
    );
    admitted(admit_clone(&f, held, evidence, 2, CLAIM));
}

#[test]
fn invalid_capacity_and_overflow_fail_closed() {
    let f = Fixture::sealed();
    let now = f.clock.now().monotonic;
    let (held, evidence) = observations(VOLUME, now);
    let policy = VmPolicy::default();
    for limit in [0, policy.disk_cap + 1] {
        let mut invalid = evidence;
        invalid.limit.as_mut().unwrap().bytes = limit;
        refused(
            &admit_clone(&f, held, invalid, 2, CLAIM),
            Refusal::UnknownHost,
        );
    }
    for used in [evidence.inner.unwrap().used_bytes + 1, u64::MAX] {
        let mut invalid = evidence;
        invalid.inner.as_mut().unwrap().used_bytes = used;
        refused(
            &admit_clone(&f, held, invalid, 2, CLAIM),
            Refusal::UnknownHost,
        );
    }

    let mut invalid = evidence;
    invalid.limit.as_mut().unwrap().bytes = u64::MAX;
    invalid.inner.as_mut().unwrap().used_bytes = 0;
    invalid.inner.as_mut().unwrap().available_bytes = u64::MAX;
    assert!(
        invalid
            .capacity(
                held,
                VmPolicy {
                    disk_cap: u64::MAX,
                    ..policy
                },
                now
            )
            .is_none()
    );

    let overflow = DiskClaim {
        staging: u64::MAX,
        ..CLAIM
    };
    refused(&admit_clone(&f, held, evidence, 2, overflow), Refusal::Disk);
    assert_eq!(
        scalar(f.dir.path(), "SELECT count(*) FROM vm_disk_claims"),
        0
    );
}

#[test]
fn one_concurrent_clone_fits_the_held_volume_with_durable_staging_charged() {
    let f = Fixture::sealed();
    let (held, mut evidence) = observations(VOLUME, f.clock.now().monotonic);
    // Both requests share a sample taken before either claim materializes.
    // The inner bound would fit both claims if either staging charge were omitted.
    let inner = evidence.inner.as_mut().unwrap();
    inner.used_bytes -= 2 * MIB;
    inner.available_bytes += 2 * MIB;
    evidence.outer.as_mut().unwrap().available_bytes += 64 * MIB;
    let barrier = Barrier::new(2);
    let (first, second) = thread::scope(|threads| {
        let clone = |vm| {
            barrier.wait();
            admit_clone(&f, held, evidence, vm, CLAIM)
        };
        let first = threads.spawn(move || clone(2));
        let second = threads.spawn(move || clone(3));
        (first.join().unwrap(), second.join().unwrap())
    });
    match (first, second) {
        (Admission::Admitted(_), Admission::Refused(Refusal::Disk))
        | (Admission::Refused(Refusal::Disk), Admission::Admitted(_)) => {}
        decisions => panic!("expected one reservation, got {decisions:?}"),
    }
    assert_eq!(
        scalar(f.dir.path(), "SELECT count(*) FROM vm_disk_claims"),
        1
    );
    assert_eq!(
        scalar(f.dir.path(), "SELECT sum(persistent) FROM vm_disk_claims"),
        (CLAIM.images + CLAIM.metadata).cast_signed()
    );
    assert_eq!(
        scalar(f.dir.path(), "SELECT sum(staging) FROM vm_disk_claims"),
        CLAIM.staging.cast_signed()
    );
}

#[test]
fn interrupted_clone_charge_still_limits_next_linux_test_admission_after_reopen() {
    let f = Fixture::sealed();
    let (held, evidence) = observations(VOLUME, f.clock.now().monotonic);
    let first = admitted(admit_clone(&f, held, evidence, 2, CLAIM));
    let activity = first.activity_id();
    drop(first);

    let Fixture {
        controller,
        dir,
        clock,
    } = f;
    drop(controller);
    let controller = VmController::open(dir.path(), VmPolicy::default(), clock.clone()).unwrap();
    let reopened = Fixture {
        controller,
        dir,
        clock,
    };
    assert!(matches!(
        admit_clone(&reopened, held, evidence, 2, CLAIM),
        Admission::Existing(Receipt {
            activity_id,
            status: Status::Interrupted,
        }) if activity_id == activity
    ));
    refused(
        &admit_clone(&reopened, held, evidence, 3, CLAIM),
        Refusal::Disk,
    );
    assert_eq!(
        scalar(
            reopened.dir.path(),
            "SELECT sum(persistent + staging) FROM vm_disk_claims"
        ),
        (CLAIM.images + CLAIM.metadata + CLAIM.staging).cast_signed()
    );
}
