//! Operation-scoped readbacks inside the helper. No store operates here.
#![forbid(unsafe_code)]

use super::effect_wire::{Activation, Effect, Work};
use crate::{
    store::vm::linux_test::ReleaseOwner,
    vm::{
        Id,
        linux_storage::{
            clone::writer::{Allocation, Denied, ObjectIdentity, WriterEpoch},
            native::{
                effects::owner_authority::contract::{
                    Assignment, DisposalIntent, LeasePin, PriorBoot, Released, WorkerRelease,
                },
                installed::UNCONFIRMED,
                lease::{Grant, GrantFacts, QuotaChannel, SupervisorJournal},
            },
        },
    },
};
use std::{
    cell::{Cell, RefCell},
    time::Instant,
};

pub(super) struct LocalJournal {
    pin: Cell<LeasePin>,
    pending: RefCell<Option<Grant>>,
    facts: GrantFacts,
    quota: RefCell<Option<QuotaChannel>>,
    epoch: WriterEpoch,
    readback: Cell<Option<Readback>>,
    last_sequence: Cell<u64>,
}

#[derive(Clone, Copy)]
struct Readback {
    owner: Option<ReleaseOwner>,
    unlink: Option<ObjectIdentity>,
    prior: Option<Id>,
    by: Instant,
}

pub(super) struct FrameUse<'a>(&'a LocalJournal);

impl Drop for FrameUse<'_> {
    fn drop(&mut self) {
        self.0.readback.set(None);
        self.0.pending.take();
    }
}

impl LocalJournal {
    /// One authenticated manager bind, outside ordinary effect frames.
    pub(super) fn begin_bind(
        &self,
        active: &Activation,
        allocation: Allocation,
        quota: QuotaChannel,
        by: Instant,
    ) -> Result<FrameUse<'_>, Denied> {
        let mut pin = self.pin.get();
        if self.readback.get().is_some()
            || self.pending.borrow().is_some()
            || self.quota.borrow().is_some()
            || pin.assignment.allocation.is_some()
            || active.previous_boot.is_some()
            || active.cleanup.is_some()
            || active.epoch != self.epoch.number
            || Instant::now() >= by
            || (active.lease, active.generation) != (pin.lease, pin.generation)
        {
            return Err(UNCONFIRMED);
        }
        let old = pin.assignment;
        pin.assignment = Assignment::new(old.enrollment, Some(allocation), old.scope, old.limits)?;
        self.pending.replace(Some(Grant {
            pin,
            facts: self.facts,
            quota,
        }));
        self.readback.set(Some(Readback {
            owner: None,
            unlink: None,
            prior: None,
            by,
        }));
        Ok(FrameUse(self))
    }

    pub(super) fn begin_activation(
        &self,
        active: Activation,
        by: Instant,
    ) -> Result<FrameUse<'_>, Denied> {
        if self.readback.get().is_some()
            || self.last_sequence.get() != 1
            || self.quota.borrow().is_none()
            || Instant::now() >= by
            || active.epoch != self.epoch.number
            || (active.lease, active.generation)
                != (self.pin.get().lease, self.pin.get().generation)
        {
            return Err(UNCONFIRMED);
        }
        self.readback.set(Some(Readback {
            owner: None,
            unlink: None,
            prior: active.previous_boot,
            by,
        }));
        Ok(FrameUse(self))
    }

    pub(super) const fn new(
        pin: &LeasePin,
        facts: GrantFacts,
        epoch: WriterEpoch,
        quota: QuotaChannel,
    ) -> Self {
        Self {
            pin: Cell::new(*pin),
            pending: RefCell::new(None),
            facts,
            quota: RefCell::new(Some(quota)),
            epoch,
            readback: Cell::new(None),
            last_sequence: Cell::new(1),
        }
    }

    pub(super) fn begin(
        &self,
        active: Activation,
        sequence: u64,
        work: &Work,
        by: Instant,
    ) -> Result<FrameUse<'_>, Denied> {
        if self.readback.get().is_some()
            || self.last_sequence.get().checked_add(1) != Some(sequence)
            || Instant::now() >= by
            || active.epoch != self.epoch.number
            || (active.lease, active.generation)
                != (self.pin.get().lease, self.pin.get().generation)
            || work.assignment().ok() != Some(self.pin.get().assignment.allocation)
            || self.facts != work.grant
        {
            return Err(UNCONFIRMED);
        }
        self.last_sequence.set(sequence);
        self.readback.set(Some(Readback {
            owner: work.owner,
            unlink: match work.effect {
                Effect::RemoveFlat { object } => Some(ObjectIdentity(object)),
                _ => None,
            },
            prior: active.previous_boot,
            by,
        }));
        Ok(FrameUse(self))
    }

    fn frame(&self, lease: Id) -> Result<Readback, Denied> {
        self.readback
            .get()
            .filter(|frame| lease == self.pin.get().lease && Instant::now() < frame.by)
            .ok_or(UNCONFIRMED)
    }

    pub(super) fn deadline(&self) -> Result<Instant, Denied> {
        Ok(self.frame(self.pin.get().lease)?.by)
    }
}

impl SupervisorJournal for LocalJournal {
    fn grant(&self, expected: &Assignment) -> Result<Grant, Denied> {
        self.frame(self.pin.get().lease)?;
        if &self.pin.get().assignment != expected {
            return Err(UNCONFIRMED);
        }
        Ok(Grant {
            pin: self.pin.get(),
            facts: self.facts,
            quota: self.quota.borrow_mut().take().ok_or(UNCONFIRMED)?,
        })
    }

    fn current(&self, lease: Id) -> Result<(LeasePin, GrantFacts), Denied> {
        self.frame(lease)?;
        Ok((self.pin.get(), self.facts))
    }

    fn bind(&self, lease: Id, epoch: WriterEpoch, allocation: Allocation) -> Result<Grant, Denied> {
        self.frame(lease)?;
        let old = self.pin.get();
        let next = self.pending.borrow_mut().take().ok_or(UNCONFIRMED)?;
        if epoch != self.epoch
            || old.assignment.allocation.is_some()
            || next.pin.assignment.allocation != Some(allocation)
        {
            return Err(UNCONFIRMED);
        }
        self.pin.set(next.pin);
        Ok(next)
    }

    fn released(&self, lease: Id) -> Result<Released, Denied> {
        let frame = self.frame(lease)?;
        let owner = frame.owner.ok_or(UNCONFIRMED)?;
        Ok(Released {
            pin: self.pin.get(),
            worker: owner
                .boot
                .map_or(WorkerRelease::NeverLaunched, WorkerRelease::Reaped),
            owner: Some(owner),
        })
    }

    fn disposal_intent(&self, lease: Id) -> Result<DisposalIntent, Denied> {
        let frame = self.frame(lease)?;
        Ok(DisposalIntent {
            pin: self.pin.get(),
            owner: frame.owner.ok_or(UNCONFIRMED)?,
            object: frame.unlink.ok_or(UNCONFIRMED)?,
        })
    }

    fn prior_boot(&self, lease: Id) -> Result<PriorBoot, Denied> {
        let frame = self.frame(lease)?;
        Ok(PriorBoot {
            pin: self.pin.get(),
            boot: frame.prior.ok_or(UNCONFIRMED)?,
            journal: self.pin.get().assignment.enrollment.journal,
            ext4_uuid: self.pin.get().assignment.enrollment.ext4_uuid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::vm::linux_test::ReleaseRoute,
        vm::linux_storage::{
            clone::writer::ClaimAllocation,
            native::lease::tests::{ALLOCATION, assignment, pin},
        },
    };
    use std::{os::unix::net::UnixDatagram, time::Duration};

    #[test]
    fn readbacks_expire_at_frame_exit_and_unlink_intent_cannot_be_reused() {
        let mut assignment = assignment();
        assignment.allocation = Some(ALLOCATION);
        let pin = pin(&assignment);
        let epoch = WriterEpoch {
            binding: assignment.enrollment.binding,
            number: 6,
        };
        let (socket, _observer) = UnixDatagram::pair().unwrap();
        let facts = GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: 0,
            live_inodes: 1,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 8192,
            },
            legacy_mounts: [1, 2],
            backing: [10; 16],
        };
        let local = LocalJournal::new(
            &pin,
            facts,
            epoch,
            QuotaChannel {
                socket,
                key: [11; 32],
            },
        );
        let active = Activation {
            epoch: epoch.number,
            lease: pin.lease,
            generation: pin.generation,
            previous_boot: Some([12; 16]),
            cleanup: None,
        };
        let mut request = Work {
            effect: Effect::RemoveFlat { object: [13; 16] },
            allocation: ALLOCATION,
            grant: facts,
            owner: Some(ReleaseOwner {
                activity: 55,
                route: ReleaseRoute::Staging,
                boot: None,
            }),
            prepared: None,
        };
        let by = Instant::now() + Duration::from_secs(4);
        assert!(local.current(pin.lease).is_err());
        {
            let _frame = local.begin(active, 2, &request, by).unwrap();
            assert_eq!(local.disposal_intent(pin.lease).unwrap().object.0, [13; 16]);
            assert_eq!(local.prior_boot(pin.lease).unwrap().boot, [12; 16]);
            assert!(local.current([0; 16]).is_err());
            assert!(local.begin(active, 3, &request, by).is_err());
        }
        assert!(local.released(pin.lease).is_err());
        assert!(local.begin(active, 2, &request, by).is_err());
        assert!(
            local
                .begin(Activation { epoch: 7, ..active }, 3, &request, by)
                .is_err()
        );
        assert!(local.begin(active, 3, &request, Instant::now()).is_err());
        request.effect = Effect::SyncFlatAbsence;
        let _frame = local.begin(active, 3, &request, by).unwrap();
        assert!(local.released(pin.lease).is_ok());
        assert!(local.disposal_intent(pin.lease).is_err());
    }
}
