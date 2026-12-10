//! Bounded supervisor requests and conditional effect completion.
#![forbid(unsafe_code)]

use super::super::{
    helper::{
        WriterLink,
        effect_wire::{Activation, Effect, Reply, Work},
    },
    recovery::{EffectJournal, RecoveryJournal},
};
use super::{Custody, Selection, Session, Target, WriterBinding, held_target, no_open_attempt};
use crate::{
    store::vm::{
        VmStore, installed_linux::PreparedCloneCustody, linux_committed::proof::CommittedClone,
    },
    vm::{Id, InstalledCreatePlan, PairSlots, linux_storage::native::installed::UNCONFIRMED},
};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{
    fs::File,
    os::fd::OwnedFd,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

pub(in super::super) type Authorization = Arc<dyn Fn() -> bool + Send + Sync>;

pub(in super::super) struct Call {
    pub(in super::super) by: Instant,
    pub(in super::super) request: Request,
}

pub(in super::super) enum Request {
    Probe(u64, u64, SyncSender<Result<()>>),
    Prepare(
        Box<InstalledCreatePlan>,
        Authorization,
        tokio::sync::oneshot::Sender<Result<PreparedCloneCustody>>,
    ),
    Restart(Box<CommittedClone>, SyncSender<Result<(File, File)>>),
}

impl Custody<'_> {
    pub(super) fn run(
        &mut self,
        journal: Option<&dyn RecoveryJournal>,
        ready: &SyncSender<Result<()>>,
        queue: &Receiver<Call>,
        by: Instant,
    ) -> Result<()> {
        let mut session = self.bootstrap(journal, by)?;
        self.published.publish_bootstrap(session.binding)?;
        let journal = journal.ok_or(UNCONFIRMED)?;
        ready.try_send(Ok(())).map_err(|_| UNCONFIRMED)?;
        loop {
            match queue.recv_timeout(Duration::from_millis(100)) {
                Ok(call) => match call.request {
                    Request::Probe(bytes, objects, done) => {
                        let _ = done.try_send(self.probe(
                            journal,
                            &mut session,
                            bytes,
                            objects,
                            call.by,
                        ));
                    }
                    Request::Prepare(plan, authorize, done) => {
                        let result = (|| {
                            ensure!(authorize(), UNCONFIRMED);
                            let target =
                                self.vm_target(session.binding, plan.operation.id, plan.slots)?;
                            self.on_assignment(
                                journal,
                                &mut session,
                                target,
                                Selection::Held,
                                call.by,
                                |dispatch| {
                                    journal.prepare(&plan, &mut |edge| {
                                        ensure!(authorize(), UNCONFIRMED);
                                        dispatch(edge)
                                    })
                                },
                            )
                        })();
                        let _ = done.send(result);
                    }
                    Request::Restart(clone, done) => {
                        let result = (|| {
                            let target =
                                self.vm_target(session.binding, clone.operation, clone.slots)?;
                            ensure!(target.scope.id == clone.scope, UNCONFIRMED);
                            self.on_assignment(
                                journal,
                                &mut session,
                                target,
                                Selection::Held,
                                call.by,
                                |dispatch| {
                                    let mut inspected = false;
                                    let media = journal.restart_media(&clone, &mut |edge| {
                                        let reply = dispatch(&mut RestartInspection(edge))?;
                                        inspected = true;
                                        Ok(reply)
                                    })?;
                                    ensure!(inspected, UNCONFIRMED);
                                    Ok(media)
                                },
                            )
                        })();
                        let _ = done.try_send(result);
                    }
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
            self.slot.validate(WriterLink::check)?;
        }
    }

    fn vm_target(&self, binding: WriterBinding, operation: Id, slots: PairSlots) -> Result<Target> {
        self.store.read_only(|db| {
            binding.check(db)?;
            let target = held_target(db, binding.journal)?.ok_or(UNCONFIRMED)?;
            let claim = target.allocation.ok_or(UNCONFIRMED)?;
            ensure!(
                claim.operation == operation
                    && claim.generation == slots.disk.generation
                    && claim.generation == slots.vars.generation
                    && claim.key == slots.disk.key
                    && claim.vars == slots.vars.key,
                UNCONFIRMED
            );
            Ok(target)
        })
    }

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
        self.on_assignment(
            port,
            session,
            target,
            Selection::PlannedProbe,
            by,
            |dispatch| port.probe(&plan, dispatch),
        )
    }

    pub(super) fn on_assignment<T>(
        &mut self,
        port: &dyn RecoveryJournal,
        session: &mut Session,
        target: Target,
        selection: Selection,
        by: Instant,
        run: impl FnOnce(&mut super::super::recovery::Dispatch<'_>) -> Result<T>,
    ) -> Result<T> {
        let _admission = self.store.storage_admission()?;
        self.store.read_only(|db| {
            session.binding.check(db)?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            selection.check(db, session.binding.journal, self.probe, target)?;
            if session.target != target || matches!(selection, Selection::PlannedProbe) {
                no_open_attempt(db)?;
            }
            Ok(())
        })?;
        let result = (|| {
            if session.target != target {
                self.published.set(None)?;
                *session = self.activate(target, Some(port), selection, by)?;
            }
            let link = self.slot.current_mut()?;
            run(&mut |effects| dispatch(self.store, session, link, effects, by))
        })();
        if result.is_err() && self.slot.validate(WriterLink::check).is_err() {
            self.published.set(None)?;
            self.slot.retire(|link| {
                self.manager
                    .drain(link, Instant::now() + super::super::TIMEOUT)
            })?;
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
) -> Result<Reply> {
    let (work, input) = store.transact(|db| {
        session.binding.check(db)?;
        link.check()?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        let (work, input) = journal.authorize(db, session.activation)?;
        ensure!(
            session.target.allocation == Some(work.allocation)
                && held_target(db, session.binding.journal)? == Some(session.target),
            UNCONFIRMED
        );
        Ok((work, input))
    })?;
    let reply = link.perform(session.activation, work, input, by)?;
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
            ensure!(Instant::now() < by, UNCONFIRMED);
            Ok(())
        },
    );
    if confirmed.is_err() {
        link.fence();
    }
    confirmed?;
    Ok(reply)
}

struct RestartInspection<'a>(&'a mut dyn EffectJournal);

impl EffectJournal for RestartInspection<'_> {
    fn authorize(
        &mut self,
        db: &Connection,
        active: Activation,
    ) -> Result<(Work, Option<OwnedFd>)> {
        let (work, fd) = self.0.authorize(db, active)?;
        ensure!(
            work.effect == Effect::InspectRestart && fd.is_none(),
            UNCONFIRMED
        );
        Ok((work, fd))
    }

    fn confirm(&mut self, db: &Connection, active: Activation, reply: &Reply) -> Result<()> {
        self.0.confirm(db, active, reply)
    }
}
