//! The two setup acknowledgments are role-specific, allocation-specific and single use.
#![forbid(unsafe_code)]
use super::super::{effect_wire::Activation, local_journal::LocalJournal};
use super::*;
use crate::vm::linux_storage::{
    clone::writer::{ClaimAllocation, WriterEpoch},
    native::lease::{
        GrantFacts, SupervisorJournal,
        tests::{ALLOCATION, assignment, pin},
    },
};

pub(in super::super) fn setup() -> Setup {
    let a = assignment();
    let e = a.enrollment;
    let s = a.scope;
    let pin = pin(&a);
    let profile = ProfilePins {
        binding: e.binding,
        journal: e.journal,
        issuer: e.issuer,
        invocation: e.invocation,
        boot: e.boot,
        workspace: (e.workspace.mount, e.workspace.device, e.workspace.inode),
        outer: (e.outer.mount, e.outer.device, e.outer.inode),
        outer_fsid: e.outer_fsid,
        metadata_profile: e.metadata_profile,
        ext4_uuid: e.ext4_uuid,
        workspace_incarnation: e.workspace_incarnation,
        owner: (e.owner, e.primary_gid),
        scope: (s.id, s.gid, s.anchor, s.baseline_objects, s.baseline_bytes),
        limits: (a.limits.objects, a.limits.bytes),
        obligated_bytes: 0,
        metadata_floor: 4096,
    };
    let activation = Activation {
        epoch: 4,
        lease: pin.lease,
        generation: pin.generation,
        cleanup: None,
        previous_boot: None,
    };
    Setup {
        bound: Bound {
            ticket: Ticket {
                supervisor: e.invocation,
                helper: [41; 16],
                scope: s.id,
                activation,
            },
            allocation: ALLOCATION,
        },
        profile,
        client: (1, 2),
        server: (1, 3),
        digest: Sha256::digest([17; 32]).into(),
        deadline: effect_wire::deadline(Instant::now() + Duration::from_secs(4)).unwrap(),
    }
}

#[test]
fn neither_role_can_ack_for_the_other_or_for_a_different_pin() -> Result<()> {
    let expected = setup();
    let observer = || {
        expected.observer(
            &expected.bound.ticket,
            Some(ALLOCATION),
            &expected.profile,
            expected.server,
            &[17; 32],
        )
    };
    let helper = || Ack::Helper {
        setup: Box::new(expected),
    };
    ready(&expected, observer()?, helper())?;
    assert!(ready(&expected, helper(), helper()).is_err());
    assert!(ready(&expected, observer()?, observer()?).is_err());
    assert!(
        expected
            .observer(
                &expected.bound.ticket,
                None,
                &expected.profile,
                expected.server,
                &[17; 32]
            )
            .is_err()
    );
    for change in 0..4 {
        let mut wrong = expected;
        match change {
            0 => wrong.bound.allocation.vars = [67; 16],
            1 => wrong.bound.ticket.activation.epoch += 1,
            2 => wrong.profile.scope.2 = [71; 16],
            _ => wrong.digest = [13; 32],
        }
        assert!(
            ready(
                &expected,
                Ack::Observer {
                    setup: Box::new(wrong)
                },
                helper()
            )
            .is_err()
        );
        assert!(
            ready(
                &expected,
                observer()?,
                Ack::Helper {
                    setup: Box::new(wrong)
                }
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn helper_bind_consumes_one_live_frame_on_the_original_lease() -> Result<()> {
    let a = assignment();
    let pin = pin(&a);
    let active = setup().bound.ticket.activation;
    let epoch = WriterEpoch {
        binding: a.enrollment.binding,
        number: active.epoch,
    };
    let facts = GrantFacts {
        unlinked_bytes: 0,
        reserved_bytes: 0,
        live_inodes: 1,
        peak: ClaimAllocation {
            live_objects: 4,
            charged_bytes: 8192,
        },
        legacy_mounts: [1, 2],
        backing: [33; 16],
    };
    let quota = || QuotaChannel {
        key: [11; 32],
        socket: UnixDatagram::pair().unwrap().0,
    };
    let journal = LocalJournal::new(&pin, facts, epoch, quota());
    let by = Instant::now() + Duration::from_secs(4);
    {
        let _frame = journal.begin_activation(active, by)?;
        journal.grant(&a)?;
        assert!(journal.bind(pin.lease, epoch, ALLOCATION).is_err());
    }
    assert!(
        journal
            .begin_bind(&Activation { epoch: 9, ..active }, ALLOCATION, quota(), by)
            .is_err()
    );
    {
        let _frame = journal.begin_bind(&active, ALLOCATION, quota(), by)?;
        assert_eq!(journal.current(pin.lease)?.0, pin);
        let bound = journal.bind(pin.lease, epoch, ALLOCATION)?;
        assert_eq!(
            (bound.pin.lease, bound.pin.generation),
            (pin.lease, pin.generation)
        );
        assert_eq!(bound.pin.assignment.allocation, Some(ALLOCATION));
        assert_eq!(journal.current(pin.lease)?.0, bound.pin);
        assert!(journal.bind(pin.lease, epoch, ALLOCATION).is_err());
    }
    assert!(
        journal
            .begin_bind(&active, ALLOCATION, quota(), by)
            .is_err()
    );
    Ok(())
}
