//! Bounded supervisor requests and conditional effect completion.
#![forbid(unsafe_code)]

use super::super::{
    QualificationRequest,
    helper::{
        WriterLink,
        effect_wire::{Effect, Reply},
    },
    recovery::{EffectJournal, RecoveryJournal},
    settlement,
};
use super::{
    Custody, Selection, Session, Target, WriterBinding, held_target, hold_authority,
    no_open_attempt,
};
use crate::{
    mcp::vm::linux_test_run::OfflineTestVm,
    service::linux_test_installed::runtime::{CloneGrant, CloneGrantEdge, CreateAuthority},
    store::vm::{
        VmStore, installed_linux::PreparedCloneCustody, linux_committed::proof::CommittedClone,
    },
    vm::{Id, InstalledCreatePlan, linux_storage::native::installed::UNCONFIRMED},
};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

pub(in super::super) type CloneGrantSource = Arc<dyn Fn() -> Option<CloneGrant> + Send + Sync>;

pub(in super::super) struct Call {
    pub(in super::super) by: Instant,
    pub(in super::super) request: Request,
}

pub(in super::super) enum Request {
    #[cfg(test)]
    Probe(u64, u64, SyncSender<Result<()>>),
    Admit(
        Box<super::create::Input>,
        CreateAuthority,
        SyncSender<Result<Arc<super::create::Admission>>>,
    ),
    Qualify(Box<QualificationRequest>, SyncSender<Result<()>>),
    Prepare(
        Box<InstalledCreatePlan>,
        CloneGrantSource,
        tokio::sync::oneshot::Sender<Result<PreparedCloneCustody>>,
    ),
    Birth(
        Box<CommittedClone>,
        WriterBinding,
        crate::store::vm::linux_test::BootEpoch,
        SyncSender<()>,
        SyncSender<Result<[File; 3]>>,
    ),
    Restart(
        Box<CommittedClone>,
        WriterBinding,
        SyncSender<Result<(File, File)>>,
    ),
    /// ADR 0101 B08-B. Read-only: identifiers in, 32 bytes out.
    MeasureSeed(
        Box<CommittedClone>,
        WriterBinding,
        crate::store::vm::linux_test::BootEpoch,
        Effect,
        SyncSender<()>,
        SyncSender<Result<[u8; 32]>>,
    ),
    #[cfg(test)]
    Settle(OfflineTestVm, SyncSender<Result<(bool, bool)>>),
    Dispose(
        OfflineTestVm,
        WriterBinding,
        SyncSender<()>,
        SyncSender<Result<(bool, bool)>>,
    ),
    Receipt(OfflineTestVm, SyncSender<Result<bool>>),
}

#[derive(Clone, Copy)]
enum Purpose<'a> {
    #[cfg(test)]
    Probe,
    Prepare {
        grants: &'a CloneGrantSource,
        vm: Id,
        operation: Id,
    },
}

impl Custody<'_> {
    pub(super) fn run(
        &mut self,
        journal: Option<&dyn RecoveryJournal>,
        ready: &SyncSender<Result<()>>,
        queue: &Receiver<Call>,
        by: Instant,
    ) -> Result<()> {
        let session = self.bootstrap(journal, by)?;
        self.published.publish_bootstrap(session.binding)?;
        ready.try_send(Ok(())).map_err(|_| UNCONFIRMED)?;
        self.serve_requests(session, journal, queue)
    }

    pub(super) fn serve_requests(
        &mut self,
        mut session: Session,
        journal: Option<&dyn RecoveryJournal>,
        queue: &Receiver<Call>,
    ) -> Result<()> {
        let mut admission = std::sync::Weak::new();
        loop {
            match queue.recv_timeout(Duration::from_millis(100)) {
                Ok(call) => match call.request {
                    #[cfg(test)]
                    Request::Probe(bytes, objects, done) => {
                        let result = journal.ok_or_else(|| UNCONFIRMED.into()).and_then(|port| {
                            self.probe(port, &mut session, bytes, objects, call.by)
                        });
                        let _ = done.try_send(result);
                    }
                    Request::Admit(input, authority, done) => {
                        let result = self.admit(&mut session, *input, &authority, call.by);
                        if let Ok(selected) = &result {
                            admission = Arc::downgrade(selected);
                        }
                        let _ = done.try_send(result);
                    }
                    Request::Qualify(request, done) => {
                        let result = self.qualify_probe(&mut session, *request, call.by);
                        let _ = done.try_send(result);
                    }
                    Request::Prepare(plan, grants, done) => {
                        let result = (|| {
                            if journal.is_none() {
                                let selected = std::mem::take(&mut admission)
                                    .upgrade()
                                    .ok_or(UNCONFIRMED)?;
                                return self.prepare_installed(
                                    &mut session,
                                    &selected,
                                    &plan,
                                    &grants,
                                    call.by,
                                );
                            }
                            let journal = journal.ok_or(UNCONFIRMED)?;
                            let target = self.vm_target(session.binding, &plan)?;
                            self.on_assignment(
                                journal,
                                &mut session,
                                target,
                                Purpose::Prepare {
                                    grants: &grants,
                                    vm: plan.owned_vm.vm_id,
                                    operation: plan.operation.id,
                                },
                                call.by,
                                |dispatch| journal.prepare(&plan, dispatch),
                            )
                        })();
                        let _ = done.send(result);
                    }
                    Request::Receipt(offline, done) => {
                        let result = self.installed.ok_or_else(|| UNCONFIRMED.into()).and_then(
                            |(scope, _)| {
                                settlement::confirmed(self.store, scope, offline, session.binding)
                            },
                        );
                        let _ = done.try_send(result);
                    }
                    Request::Dispose(offline, expected, begin, done) => {
                        // Rendezvous before the first effect. A timed-out caller drops
                        // the receiver and no queued request can then start.
                        if begin.send(()).is_err() {
                            continue;
                        }
                        let result = VmStore::without_waiting(|| {
                            ensure!(
                                Instant::now() < call.by
                                    && session.binding == expected
                                    && self.published.get()? == expected,
                                UNCONFIRMED
                            );
                            self.store.read_only(|db| expected.check(db))?;
                            self.settle(&mut session, offline, call.by)
                        });
                        let retired = self.retire_failed_writer();
                        let _ = done.try_send(result);
                        retired?;
                    }
                    #[cfg(test)]
                    Request::Settle(offline, done) => {
                        let result = self.settle(&mut session, offline, call.by);
                        // The sweep may report retention after fencing its writer. Drain
                        // after settle has released the store and admission guards.
                        let retired = self.retire_failed_writer();
                        let _ = done.try_send(result);
                        retired?;
                    }
                    Request::Birth(committed, binding, boot, begin, done) => {
                        if begin.send(()).is_err() {
                            continue;
                        }
                        let result = VmStore::without_waiting(|| {
                            self.birth(&session, binding, &committed, boot, call.by)
                        });
                        let retired = self.retire_failed_writer();
                        let _ = done.try_send(result);
                        retired?;
                    }
                    Request::MeasureSeed(committed, binding, boot, effect, begin, done) => {
                        if begin.send(()).is_err() {
                            continue;
                        }
                        let result = VmStore::without_waiting(|| {
                            self.measure_seed(&session, binding, &committed, boot, effect, call.by)
                        });
                        let retired = self.retire_failed_writer();
                        let _ = done.try_send(result);
                        retired?;
                    }
                    Request::Restart(committed, binding, done) => {
                        let result = self.restart(&session, binding, &committed, call.by);
                        let retired = self.retire_failed_writer();
                        let _ = done.try_send(result);
                        retired?;
                    }
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
            if !self.slot.is_vacant() {
                self.published.get()?;
                self.slot.validate(WriterLink::check)?;
            }
        }
    }

    fn retire_failed_writer(&mut self) -> Result<()> {
        if !self.slot.is_vacant() && self.slot.validate(WriterLink::check).is_err() {
            // ADR 0100 X06 contract 3: the exclusive span covers the clear and the drain.
            let published = self.published;
            let _exclusive = published.turn(Instant::now() + super::super::TIMEOUT)?;
            published.set(None)?;
            self.slot.retire(|link| {
                self.manager
                    .drain(link, Instant::now() + super::super::TIMEOUT)
            })?;
        }
        Ok(())
    }

    fn settle(
        &mut self,
        session: &mut Session,
        offline: OfflineTestVm,
        by: Instant,
    ) -> Result<(bool, bool)> {
        let (scope, clock) = self.installed.ok_or(UNCONFIRMED)?;
        let now = clock.sample()?.vm().utc_ms;
        let _admission = self.store.storage_admission()?;
        self.store.read_only(|db| no_open_attempt(db))?;
        let journal = session.binding.journal;
        if let Some(target) = settlement::target(self.store, scope, offline, journal)?
            && (session.target != target || self.slot.is_vacant())
        {
            self.store.read_only(|db| {
                session.binding.check(db)?;
                Selection::Held.check(db, journal, self.probe, target)?;
                no_open_attempt(db)
            })?;
            // ADR 0100 X06 contract 3: exclusive until the successor's set or the retirement.
            let published = self.published;
            let _exclusive = published.turn(by)?;
            published.withdraw(None, by)?;
            match self.activate(target, None, Selection::Held, by, None) {
                Ok(next) => *session = next,
                Err(error) => {
                    self.slot.retire(|link| {
                        self.manager
                            .drain(link, Instant::now() + super::super::TIMEOUT)
                    })?;
                    return Err(error);
                }
            }
        }
        settlement::settle(
            self.store,
            session,
            self.slot.current_mut()?,
            scope,
            offline,
            (now, by),
        )
    }

    fn vm_target(&self, binding: WriterBinding, plan: &InstalledCreatePlan) -> Result<Target> {
        self.store.read_only(|db| {
            binding.check(db)?;
            let target = held_target(db, binding.journal)?.ok_or(UNCONFIRMED)?;
            let claim = target.allocation.ok_or(UNCONFIRMED)?;
            let vm: Id = db.query_row(
                "SELECT vm FROM linux_test_allocation_v1 WHERE operation=?1",
                [claim.operation],
                |row| row.get(0),
            )?;
            let slots = plan.slots;
            ensure!(
                vm == plan.owned_vm.vm_id
                    && claim.operation == plan.operation.id
                    && claim.generation == slots.disk.generation
                    && claim.generation == slots.vars.generation
                    && claim.key == slots.disk.key
                    && claim.vars == slots.vars.key,
                UNCONFIRMED
            );
            Ok(target)
        })
    }

    #[cfg(test)]
    fn probe(
        &mut self,
        port: &dyn RecoveryJournal,
        session: &mut Session,
        bytes: u64,
        objects: u64,
        by: Instant,
    ) -> Result<()> {
        let scope = self.probe;
        let plan = self.store.read_only(|db| {
            session.binding.check(db)?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            port.plan_probe(db, scope, bytes, objects)
        })?;
        plan.check().map_err(|_| UNCONFIRMED)?;
        ensure!(
            plan.owner == self.owner
                && plan.scope == scope
                && plan.prior_epoch == session.binding.epoch.number
                && plan.charge_bytes == bytes,
            UNCONFIRMED
        );
        let target = Target {
            scope,
            allocation: Some(plan.claim),
        };
        self.on_assignment(port, session, target, Purpose::Probe, by, |dispatch| {
            port.probe(&plan, dispatch)
        })
    }

    fn on_assignment<T>(
        &mut self,
        port: &dyn RecoveryJournal,
        session: &mut Session,
        target: Target,
        purpose: Purpose<'_>,
        by: Instant,
        run: impl FnOnce(&mut super::super::recovery::Dispatch<'_>) -> Result<T>,
    ) -> Result<T> {
        let selection = match purpose {
            #[cfg(test)]
            Purpose::Probe => Selection::PlannedProbe,
            Purpose::Prepare { .. } => Selection::Held,
        };
        let _admission = self.store.storage_admission()?;
        let needs_activation = session.target != target || self.slot.is_vacant();
        self.store.read_only(|db| {
            session.binding.check(db)?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            selection.check(db, session.binding.journal, self.probe, target)?;
            if needs_activation || matches!(selection, Selection::PlannedProbe) {
                no_open_attempt(db)?;
            }
            Ok(())
        })?;
        let result = (|| {
            if needs_activation {
                let grant;
                let edge = match purpose {
                    #[cfg(test)]
                    Purpose::Probe => None,
                    Purpose::Prepare {
                        grants,
                        vm,
                        operation,
                    } => {
                        grant = grants().ok_or(UNCONFIRMED)?;
                        Some(grant.edge(vm, operation, by).ok_or(UNCONFIRMED)?)
                    }
                };
                let by = edge.as_ref().map_or(by, CloneGrantEdge::deadline);
                // ADR 0100 X06 contract 3: exclusive until the successor's set or the
                // retirement, on error paths too.
                let published = self.published;
                let _exclusive = published.turn(by)?;
                published.withdraw(edge.as_ref(), by)?;
                match self.activate(target, Some(port), selection, by, edge.as_ref()) {
                    Ok(next) => *session = next,
                    Err(error) => {
                        // The incumbent has been withdrawn. A successor whose lease never
                        // committed or bound cannot serve requests for the old session.
                        self.slot.retire(|link| {
                            self.manager
                                .drain(link, Instant::now() + super::super::TIMEOUT)
                        })?;
                        return Err(error);
                    }
                }
            }
            let link = self.slot.current_mut()?;
            run(&mut |effects| match purpose {
                #[cfg(test)]
                Purpose::Probe => dispatch(self.store, session, link, effects, by, None),
                Purpose::Prepare {
                    grants,
                    vm,
                    operation,
                } => {
                    let grant = grants().ok_or(UNCONFIRMED)?;
                    let edge = grant.edge(vm, operation, by).ok_or(UNCONFIRMED)?;
                    dispatch(
                        self.store,
                        session,
                        link,
                        effects,
                        edge.deadline(),
                        Some(&edge),
                    )
                }
            })
        })();
        if result.is_err() {
            self.retire_failed_writer()?;
        }
        result
    }
}

pub(super) fn dispatch(
    store: &VmStore,
    session: &Session,
    link: &mut WriterLink,
    journal: &mut dyn EffectJournal,
    by: Instant,
    grant: Option<&CloneGrantEdge<'_>>,
) -> Result<Reply> {
    let check_grant = || {
        ensure!(grant.is_none_or(CloneGrantEdge::is_live), UNCONFIRMED);
        Ok(())
    };
    let (work, input) = store.transact(|db| {
        session.binding.check(db)?;
        link.check()?;
        check_grant()?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        let (work, input) = journal.authorize(db, session.activation)?;
        ensure!(
            work.effect.is_preparation() == grant.is_some()
                && session.target.allocation == Some(work.allocation)
                && held_target(db, session.binding.journal)? == Some(session.target),
            UNCONFIRMED
        );
        Ok((work, input))
    })?;
    let reply = link.perform_guarded(session.activation, work, input, by, check_grant)?;
    let confirmed = store.transact_guarded(
        |db| {
            session.binding.check(db)?;
            ensure!(
                held_target(db, session.binding.journal)? == Some(session.target),
                UNCONFIRMED
            );
            journal.confirm(db, session.activation, &reply)
        },
        |db| {
            session.binding.check(db)?;
            link.check()?;
            hold_authority(grant, by)
        },
    );
    if confirmed.is_err() {
        link.fence();
    }
    confirmed?;
    Ok(reply)
}
