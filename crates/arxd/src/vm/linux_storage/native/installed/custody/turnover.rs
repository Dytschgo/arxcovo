//! One admitted helper at a time on the custody thread.
#![forbid(unsafe_code)]

use super::session::{Target, no_open_attempt};
use crate::{store::vm::VmStore, vm::linux_storage::native::installed::UNCONFIRMED};
use anyhow::{Result, ensure};

pub(super) struct SessionSlot<T> {
    current: Option<(Target, T)>,
    uncertain: bool,
}

impl<T> Default for SessionSlot<T> {
    fn default() -> Self {
        Self {
            current: None,
            uncertain: false,
        }
    }
}

impl<T> SessionSlot<T> {
    pub(super) fn is_vacant(&self) -> bool {
        self.current.is_none() && !self.uncertain
    }

    pub(super) fn validate(&self, check: impl FnOnce(&T) -> Result<()>) -> Result<()> {
        ensure!(!self.uncertain, UNCONFIRMED);
        check(&self.current.as_ref().ok_or(UNCONFIRMED)?.1)
    }

    pub(super) fn bound(&mut self, target: Target) -> Result<()> {
        ensure!(!self.uncertain, UNCONFIRMED);
        let (current, _) = self.current.as_mut().ok_or(UNCONFIRMED)?;
        ensure!(
            current.scope == target.scope
                && current.allocation.is_none()
                && target.allocation.is_some(),
            UNCONFIRMED
        );
        *current = target;
        Ok(())
    }

    pub(super) fn current_mut(&mut self) -> Result<&mut T> {
        ensure!(!self.uncertain, UNCONFIRMED);
        Ok(&mut self.current.as_mut().ok_or(UNCONFIRMED)?.1)
    }

    pub(super) fn current(&self) -> Result<&T> {
        ensure!(!self.uncertain, UNCONFIRMED);
        self.current
            .as_ref()
            .map(|(_, link)| link)
            .ok_or_else(|| UNCONFIRMED.into())
    }

    /// Hold this mutable session exclusion before taking any store lock.
    /// The lease publisher must repeat the open-attempt check in its atomic
    /// epoch transaction. The first activation is restart reconciliation.
    pub(super) fn select(
        &mut self,
        store: &VmStore,
        desired: Target,
        valid: impl FnOnce(&T) -> Result<()>,
        drain: impl FnOnce(T) -> Result<()>,
        start: impl FnOnce() -> Result<T>,
    ) -> Result<&mut T> {
        ensure!(!self.uncertain, UNCONFIRMED);
        let reusable = self
            .current
            .as_ref()
            .is_some_and(|(existing, helper)| *existing == desired && valid(helper).is_ok());
        if !reusable {
            if self.current.is_some() {
                // This refusal leaves a healthy incumbent in place.
                store.read_only(|db| no_open_attempt(db))?;
                self.retire(drain)?;
                store.read_only(|db| no_open_attempt(db))?;
            }
            // Failed launch may have created a process even when no offer
            // was received. Keep successors barred on this manager port.
            self.uncertain = true;
            self.current = Some((desired, start()?));
            self.uncertain = false;
        }
        self.current
            .as_mut()
            .map(|(_, helper)| helper)
            .ok_or_else(|| UNCONFIRMED.into())
    }

    pub(super) fn retire(&mut self, drain: impl FnOnce(T) -> Result<()>) -> Result<()> {
        if let Some((_, current)) = self.current.take() {
            self.uncertain = true;
            drain(current)?;
            self.uncertain = false;
        }
        ensure!(!self.uncertain, UNCONFIRMED);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{
        linux_storage::{clone::writer::ClaimScope, native::sweep::fixture::Fixture},
        linux_test_admission::native::ledger::GuestLedger,
    };
    use rusqlite::params;
    use std::cell::RefCell;

    fn target(tag: u8) -> Target {
        Target {
            scope: ClaimScope {
                id: [tag; 16],
                gid: 2000 + u32::from(tag),
                anchor: [tag + 2; 16],
                baseline_objects: 1,
                baseline_bytes: 4096,
            },
            allocation: None,
        }
    }

    #[test]
    fn reuses_incumbent_and_checks_phase_15_before_draining_or_launching() {
        let fixture = Fixture::new();
        let store = fixture.store();
        GuestLedger::open_private(store).unwrap();
        let log = RefCell::new(Vec::new());
        let mut slot = SessionSlot::default();
        let first = target(1);
        let second = target(2);
        let drain = |old| {
            assert_eq!(old, 1);
            // Draining can wait on another process and must have no store lock.
            store.read_only(|_| Ok(()))?;
            log.borrow_mut().push("drained");
            Ok(())
        };
        let start = || {
            log.borrow_mut().push("successor");
            Ok(2)
        };
        slot.select(store, first, |_| Ok(()), drain, || Ok(1))
            .unwrap();
        assert_eq!(
            *slot.select(store, first, |_| Ok(()), drain, start).unwrap(),
            1
        );
        store
            .transact(|db| {
                db.execute(
                    "INSERT INTO linux_test_guest_attempt_v1 VALUES
                  (1,?1,'owner',?1,?1,?1,?1,?1,1,15,1,0,0,0,X'0102')",
                    params![[5u8; 16]],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            slot.select(store, second, |_| Ok(()), drain, start)
                .is_err()
        );
        assert!(log.borrow().is_empty());
        store
            .transact(|db| {
                db.execute(
                    "UPDATE linux_test_guest_attempt_v1 SET phase=14,active_slot=NULL",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            *slot
                .select(store, second, |_| Ok(()), drain, start)
                .unwrap(),
            2
        );
        assert_eq!(*log.borrow(), ["drained", "successor"]);
    }

    #[test]
    fn unknown_drain_or_failed_activation_permanently_fences_successors() {
        let fixture = Fixture::new();
        let store = fixture.store();
        GuestLedger::open_private(store).unwrap();
        for fail_drain in [false, true] {
            let mut slot = SessionSlot::default();
            if fail_drain {
                slot.select(store, target(1), |_| Ok(()), |_| Ok(()), || Ok(1))
                    .unwrap();
            }
            assert!(
                slot.select(
                    store,
                    target(2),
                    |_| Ok(()),
                    |_| Err(UNCONFIRMED.into()),
                    || Err(UNCONFIRMED.into()),
                )
                .is_err()
            );
            assert!(
                slot.select(
                    store,
                    target(3),
                    |_| Ok(()),
                    |_| Ok(()),
                    || panic!("successor launched after ambiguous custody"),
                )
                .is_err()
            );
        }
    }
}
