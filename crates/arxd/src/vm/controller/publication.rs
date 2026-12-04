use super::super::{
    model::{
        Clock, FailureReason, Id, OperationRef, PUBLISH_ACTION, Refusal, RequestId, Subject,
        UNPUBLISH_ACTION,
    },
    static_web::StaticState,
};
use super::{VmController, map_full, utc};
use crate::store::vm as store;
use anyhow::Result;
use rusqlite::params;

impl<C: Clock> VmController<C> {
    pub(crate) fn publication_intent(&self) -> Result<Option<store::publish::Intent>> {
        self.store.transact(|db| store::publish::current(db))
    }

    pub(crate) fn publication_status(
        &self,
        principal: &str,
        vm: Id,
    ) -> Result<Result<store::publish::SiteStatus, Refusal>> {
        self.store.transact(|db| {
            if store::static_vm::rows(db, principal, Some(vm), None, 1)?.is_empty() {
                return Ok(Err(Refusal::NotFound));
            }
            if let Some(intent) = store::publish::current(db)?.filter(|intent| intent.vm == vm) {
                let hosts = intent
                    .hosts
                    .into_iter()
                    .map(|host| store::publish::HostStatusView {
                        position: host.position,
                        state: host.state,
                        ambiguous: host.ambiguous,
                        route_slot: host.route.as_ref().map(|r| r.route_slot),
                        project_id: host.route.as_ref().map(|r| r.project_id.clone()),
                        service: host.route.as_ref().map(|r| r.service.clone()),
                        reason: host.reason,
                    })
                    .collect();
                return Ok(Ok(store::publish::SiteStatus {
                    phase: Some(intent.phase),
                    reason: intent.reason,
                    hosts,
                }));
            }
            let reason = db
                .query_row(
                    "SELECT publication_failure FROM vm_static_instances WHERE id=?1",
                    [vm],
                    |row| row.get::<_, Option<i64>>(0),
                )?
                .map(FailureReason::from_code)
                .transpose()?;
            Ok(Ok(store::publish::SiteStatus {
                phase: None,
                reason,
                hosts: Vec::new(),
            }))
        })
    }

    pub(crate) fn admit_publication(
        &self,
        principal: &str,
        key: RequestId,
        vm: Id,
        intent: Option<(
            &store::publish::Intent,
            &super::super::static_web::StaticName,
        )>,
    ) -> Result<Result<OperationRef, Refusal>> {
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        let now = utc(self.clock.now())?;
        let action = if intent.is_some() {
            PUBLISH_ACTION
        } else {
            UNPUBLISH_ACTION
        };
        let binding = store::Binding {
            principal,
            key,
            subject: Subject::Vm(vm),
            action,
        };
        map_full(self.store.transact(|db| {
            match binding.replay(db, now, gate.closed)? {
                Err(reason) => return Ok(Err(reason)),
                Ok(Some(replay)) => return Ok(Ok(replay.operation)),
                Ok(None) => {}
            }
            let mut rows = store::static_vm::rows(db, principal, Some(vm), None, 1)?;
            let Some(row) = rows.pop() else {
                return Ok(Err(Refusal::NotFound));
            };
            if store::count(
                db,
                "SELECT count(*) FROM activity WHERE status=0 AND actor='agent'",
                [],
            )? >= store::MAX_CALLER_PENDING
            {
                return Ok(Err(Refusal::PendingFull));
            }
            let current = store::publish::current(db)?;
            if let Some((intent, name)) = intent {
                if store::snapshot::unsettled(db, vm)? {
                    return Ok(Err(Refusal::Busy));
                }
                if current.is_some() {
                    return Ok(Err(Refusal::PublishCleanupPending));
                }
                if row.name != *name {
                    return Ok(Err(Refusal::PublishTargetMismatch));
                }
                if row.state != StaticState::Running
                    || store::count(
                        db,
                        "SELECT count(*) FROM activity WHERE vm=?1 AND status=0",
                        [vm],
                    )? != 0
                {
                    return Ok(Err(Refusal::NotReady));
                }
                if store::count(
                    db,
                    "SELECT count(*) FROM vm_generations WHERE static_id=?1 AND id=?2 AND active=1",
                    params![vm, intent.generation],
                )? == 0
                {
                    return Ok(Err(Refusal::NotReady));
                }
                for route in intent.hosts.iter().filter_map(|host| host.route.as_ref()) {
                    if store::count(db, "SELECT count(*) FROM vm_compose_projects p WHERE vm=?1 AND project=?2
                        AND (recovery_id IS NOT NULL
                             OR EXISTS (SELECT 1 FROM vm_compose_operations o
                                 WHERE o.vm=p.vm AND o.project=p.project AND o.receipt IS NULL AND o.closed IS NULL)
                             OR EXISTS (SELECT 1 FROM vm_compose_backup_ops b
                                 WHERE b.vm=p.vm AND b.project=p.project AND b.status='pending'))",
                        params![vm,route.project_id])? != 0 {return Ok(Err(Refusal::Busy));}
                }
                store::publish::reserve(db, intent)?;
            } else if let Some(current) = current.filter(|intent| intent.vm == vm) {
                store::publish::update(
                    db,
                    &current.nonce,
                    &store::publish::Update::Phase(store::publish::Phase::Revoking, None),
                )?;
            } else if store::snapshot::unsettled(db, vm)? {
                return Ok(Err(Refusal::Busy));
            }
            if intent.is_none() {
                db.execute(
                    "UPDATE vm_static_instances SET publication_failure=NULL WHERE id=?1",
                    [vm],
                )?;
            }
            let operation = binding.record(db, now, Some(vm), None)?;
            store::require_headroom(db)?;
            Ok(Ok(operation))
        }))
    }

    pub(crate) fn update_publication(
        &self,
        nonce: &str,
        update: store::publish::Update<'_>,
    ) -> Result<()> {
        self.store
            .transact(|db| store::publish::update(db, nonce, &update))
    }

    pub(crate) fn reconcile_publication(
        &self,
        intent: &store::publish::Intent,
        update: store::publish::Update<'_>,
        reason: Option<FailureReason>,
        released: bool,
    ) -> Result<()> {
        self.store.transact(|db| {
            // The audit records the effective cause, read before the release
            // removes the intent.
            let reason = store::publish::effective_cause(db, &intent.nonce, reason)?;
            store::publish::update(db, &intent.nonce, &update)?;
            // One daemon receipt for loss or a completed reconciliation.
            // Retry turns with unchanged pending cleanup cannot fill the audit.
            if released || intent.phase == store::publish::Phase::Published {
                let now = utc(self.clock.now())?;
                db.execute(
                    "INSERT INTO activity(principal,actor,vm_owner,vm,action,started_ms,
                       status,finished_ms,terminal_order,cleanup_confirmed,publication_failure)
                     SELECT 'arxd','daemon',principal,id,17,?2,?3,?2,
                         (SELECT coalesce(max(terminal_order),0)+1 FROM activity),?4,?5
                     FROM vm_static_instances WHERE id=?1",
                    params![
                        intent.vm,
                        now,
                        if released { 1 } else { 2 },
                        released,
                        reason.map(|value| value as i64)
                    ],
                )?;
                store::prune(db)?;
            }
            Ok(())
        })
    }

    /// Commits `published` and the successful receipt in one transaction,
    /// only while `authorized` holds inside it and the intent is still
    /// `publishing`. Returns `false`, with no change, otherwise.
    pub(crate) fn commit_publication(
        &self,
        operation: OperationRef,
        nonce: &str,
        authorized: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let now = utc(self.clock.now())?;
        self.store.transact(|db| {
            if !authorized() || !store::publish::commit(db, nonce)? {
                return Ok(false);
            }
            store::publish::finish(db, operation.receipt.activity_id, now, None, None)?;
            Ok(true)
        })
    }

    /// Publication receipts still pending, for the final drain's settlement
    /// proof.
    pub(crate) fn publication_receipts_pending(&self) -> Result<usize> {
        self.store
            .transact(|db| store::publish::pending_receipts(db))
    }

    /// Settles publication receipts that lost their terminal write; see
    /// [`store::publish::settle_orphans`].
    pub(crate) fn settle_orphaned_publications(
        &self,
        live: &std::collections::HashSet<i64>,
        unconfirmed: &std::collections::HashSet<i64>,
    ) -> Result<Vec<i64>> {
        let now = utc(self.clock.now())?;
        self.store
            .transact(|db| store::publish::settle_orphans(db, live, unconfirmed, now))
    }

    pub(crate) fn finish_publication(
        &self,
        operation: OperationRef,
        update: Option<(&str, store::publish::Update<'_>)>,
        failure: Option<FailureReason>,
        cleanup: Option<bool>,
    ) -> Result<()> {
        let now = utc(self.clock.now())?;
        self.store.transact(|db| {
            if let Some((nonce, update)) = update {
                store::publish::update(db, nonce, &update)?;
            }
            store::publish::finish(db, operation.receipt.activity_id, now, failure, cleanup)
        })
    }
}
