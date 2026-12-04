use super::{
    Args, Fault, Gate, INVALID, NOT_FOUND, NOT_READY, NativeRefusal, Outcome, STATE_UNAVAILABLE,
    ToolName, VmInventory, native_reason,
};
use crate::vm::{Id, Refusal, RequestId, compose};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// A store error after the fresh-admission check rolled back names the
/// static refusal; any other store error stays `state_unavailable`.
fn fresh_fault(fenced: &std::cell::Cell<Option<NativeRefusal>>, error: anyhow::Error) -> Fault {
    fenced
        .get()
        .map_or_else(|| error.into(), |reason| Fault::new(native_reason(reason)))
}

impl VmInventory {
    fn compose_target(args: &mut Args) -> Outcome<compose::Target> {
        let vm = args.id("vm_id")?;
        let project = args.get::<String>("project_id")?;
        if !arx_guest::compose::is_project_id(&project) {
            return Err(INVALID);
        }
        Ok(compose::Target { vm, project })
    }

    fn compose_status(
        &self,
        target: &compose::Target,
        session: Option<&Arc<compose::Session>>,
    ) -> Outcome<Value> {
        use crate::store::vm::compose as db;
        let store = self.supervisor.controller.compose_store();
        let mut status = store
            .transact(|tx| db::status(tx, &self.principal, target))?
            .ok_or(NOT_FOUND)?;
        let generation = store.transact(|tx| {
            if let Some(s) = session
                && db::live_boot(tx, target.vm, s.generation, s.wire_boot)?
            {
                db::boot(tx, &self.principal, target)
            } else {
                Ok(None)
            }
        })?;
        let current = session.is_some_and(|s| {
            s.is_open()
                && status.pending.is_none()
                && generation == Some(s.generation)
                && status.generation == generation
                && status.boot == Some(s.wire_boot)
        });
        if let Some(view) = &mut status.observation {
            view.observation = arx_guest::compose::Observation::Recorded;
        }
        Ok(json!({
            "desired":status.desired, "revision":status.revision,
            "observed":status.observation, "current_boot":current,
            "operation_id":status.pending.map(hex::encode),
            "last_receipt":status.last_receipt,
            "recovery":status.recovery_id.map(|id|json!({"operation_id":hex::encode(id),
                "reason":"compose_recovery_required","next_action":"retry_mutation_on_verified_boot_to_query_guest_receipt"})),
        }))
    }

    fn admit_compose_mutation(
        &self,
        request: &compose::Mutation,
        session: Option<&Arc<compose::Session>>,
        static_refusal: Option<NativeRefusal>,
    ) -> Outcome<(compose::Intent, Id, bool)> {
        use crate::store::vm::compose as db;
        let store = self.supervisor.controller.compose_store();
        let key = request.key.key;
        let fenced = std::cell::Cell::new(None);
        let admission = store.transact(|tx| {
            if let Some(known) = db::replay(tx, &self.principal, key)? {
                return Ok(if known.replay_matches(request) {
                    Ok(known)
                } else {
                    Err(compose::Fault::KeyCollision)
                });
            }
            if crate::store::vm::count(
                tx,
                "SELECT count(*) FROM vm_operations WHERE principal=?1 AND request_key=?2",
                rusqlite::params![self.principal, key],
            )? != 0
            {
                return Ok(Err(compose::Fault::KeyCollision));
            }
            if db::status(tx, &self.principal, &request.target)?.is_none() {
                return Ok(Err(compose::Fault::NotFound));
            }
            let Some(session) = session else {
                return Ok(Err(compose::Fault::NotReady));
            };
            if db::boot(tx, &self.principal, &request.target)? != Some(session.generation)
                || !db::live_boot(tx, request.target.vm, session.generation, session.wire_boot)?
            {
                return Ok(Err(compose::Fault::NotReady));
            }
            if !compose::deployment_preserves_routes(tx, request)? {
                return Ok(Err(compose::Fault::Busy));
            }
            if self.supervisor.fence_fresh_intent(&fenced) {
                return Ok(Err(compose::Fault::NotReady));
            }
            let admitted = db::admit(
                tx,
                &self.principal,
                request,
                session.generation,
                session.wire_boot,
                self.supervisor.controller.compose_now()?,
            )?;
            #[cfg(test)]
            self.supervisor.during_static_admission();
            self.supervisor.commit_fresh_intent(&fenced)?;
            Ok(admitted)
        });
        let admission = admission.map_err(|error| fresh_fault(&fenced, error))?;
        match admission {
            Ok(intent) => Ok((intent, key, false)),
            Err(compose::Fault::RecoveryRequired(old_key)) => {
                let prior = store
                    .transact(|tx| db::replay(tx, &self.principal, old_key))?
                    .ok_or(STATE_UNAVAILABLE)?;
                Ok((prior, old_key, true))
            }
            Err(compose::Fault::NotFound) => Err(NOT_FOUND),
            Err(compose::Fault::NotReady) => Err(fenced
                .get()
                .or(static_refusal)
                .map_or(NOT_READY, |r| Fault::new(native_reason(r)))),
            Err(compose::Fault::Busy) => Err(Refusal::Busy.into()),
            Err(compose::Fault::StaleKey) => Err(Refusal::StaleKey.into()),
            Err(compose::Fault::ReplayFull) => Err(Refusal::ReplayFull.into()),
            Err(compose::Fault::KeyCollision) => Err(Refusal::KeyCollision.into()),
        }
    }

    pub(super) fn compose_dispatch(
        &self,
        gate: &mut Gate,
        tool: ToolName,
        mut args: Args,
    ) -> Outcome<Value> {
        let target = Self::compose_target(&mut args)?;
        let static_refusal = self.supervisor.static_refusal();
        let session = if static_refusal.is_none() {
            self.supervisor.compose.session(target.vm)
        } else {
            None
        };
        #[cfg(test)]
        self.supervisor.after_static_lookup();
        if tool == ToolName::ComposeStatus {
            args.end()?;
            return self.compose_status(&target, session.as_ref());
        }
        let kind = match tool {
            ToolName::ComposeDeploy => compose::Kind::Deploy,
            ToolName::ComposeStart => compose::Kind::Start,
            ToolName::ComposeStop => compose::Kind::Stop,
            ToolName::ComposeDown => compose::Kind::Down,
            _ => return Err(INVALID),
        };
        let request_id = RequestId::parse(&args.get::<String>("request_id")?)?;
        let release = (kind == compose::Kind::Deploy)
            .then(|| args.id("release_id"))
            .transpose()?;
        args.end()?;
        let request = compose::Mutation {
            target,
            kind,
            key: request_id,
            release,
        };
        let (intent, drive_key, repair) =
            self.admit_compose_mutation(&request, session.as_ref(), static_refusal)?;
        while let Some(joined) = gate.compose_jobs.try_join_next() {
            if !matches!(joined, Ok(Ok(()))) {
                return Err(STATE_UNAVAILABLE);
            }
        }
        if let Some(session) = session
            .filter(|s| s.generation == intent.generation && (repair || s.wire_boot == intent.boot))
            && (repair || intent.receipt.is_none())
            && (repair || intent.closed.is_none())
            // A replay never drives guest I/O through a retired selection.
            && self.supervisor.static_refusal().is_none()
        {
            let active = gate.compose_active.clone();
            let id = intent.id;
            let started = active.lock().map_err(|_| STATE_UNAVAILABLE)?.insert(id);
            if started {
                let inventory = self.clone();
                gate.compose_jobs.spawn(async move {
                    let _running = ComposeRunning { active, id };
                    let supervisor = &inventory.supervisor;
                    // Durable pending state is the recovery authority. Drop
                    // transport and state errors without logging their contents.
                    let _ = supervisor
                        .compose
                        .drive(
                            &supervisor.controller,
                            &inventory.principal,
                            drive_key,
                            &request.target,
                            session,
                            &supervisor.cancel,
                        )
                        .await;
                    Ok(())
                });
            }
        }
        if repair {
            return Err(Refusal::ComposeRecoveryRequired.into());
        }
        Ok(
            json!({"operation_id":hex::encode(intent.id),"revision":intent.revision,
                "state":intent.receipt.as_ref().map_or_else(|| json!(intent.pending_state()), |r| json!(r.state)),
                "receipt":intent.receipt}),
        )
    }

    pub(super) fn compose_logs(&self, mut args: Args) -> Outcome<Value> {
        use crate::store::vm::compose as db;
        let target = Self::compose_target(&mut args)?;
        let limit = args
            .optional::<u32>("limit")?
            .unwrap_or(arx_guest::compose::MAX_LOG_ENTRIES);
        let cursor = args.optional::<i64>("cursor")?.unwrap_or(0);
        args.end()?;
        if !(1..=arx_guest::compose::MAX_LOG_ENTRIES).contains(&limit) || cursor < 0 {
            return Err(INVALID);
        }
        let store = self.supervisor.controller.compose_store();
        let (generation, services) = store
            .transact(|tx| {
                if db::status(tx, &self.principal, &target)?.is_none() {
                    return Ok(None);
                }
                Ok(Some((
                    db::boot(tx, &self.principal, &target)?,
                    db::service_names(tx, &target)?,
                )))
            })?
            .ok_or(NOT_FOUND)?;
        let session = self
            .supervisor
            .compose
            .session(target.vm)
            .filter(|s| Some(s.generation) == generation)
            .ok_or(Fault::new("not_ready"))?;
        if !store
            .transact(|tx| db::live_boot(tx, target.vm, session.generation, session.wire_boot))?
        {
            return Err(Fault::new("not_ready"));
        }
        let (entries, next_cursor) = tokio::runtime::Handle::current()
            .block_on(self.supervisor.compose.logs(
                session,
                target,
                compose::LogRead {
                    cursor: cursor.cast_unsigned(),
                    limit,
                    services,
                },
                &self.supervisor.cancel,
            ))
            .ok_or(Fault::new("not_ready"))?;
        Ok(json!({"entries":entries,"next_cursor":next_cursor}))
    }

    fn admit_compose_backup(
        &self,
        target: &compose::Target,
        request_id: RequestId,
        session: Option<&Arc<crate::vm::compose_backup::BackupSession>>,
        static_refusal: Option<NativeRefusal>,
    ) -> Outcome<crate::vm::compose_backup::BackupIntent> {
        use crate::store::vm::compose as db;
        use crate::vm::compose_backup::BackupFault;
        let store = self.supervisor.controller.compose_store();
        let key = request_id.key;
        let fenced = std::cell::Cell::new(None);
        let custody_present = self.supervisor.compose_backup.custody().is_some();
        let admission = store.transact(|tx| {
            if let Some(known) = db::backup_replay(tx, &self.principal, key)? {
                return Ok(if known.target == *target {
                    Ok(known)
                } else {
                    Err(BackupFault::KeyCollision)
                });
            }
            if db::status(tx, &self.principal, target)?.is_none() {
                return Ok(Err(BackupFault::NotFound));
            }
            let Some(session) = session else {
                return Ok(Err(BackupFault::NotReady));
            };
            if !custody_present {
                return Ok(Err(BackupFault::NotReady));
            }
            if db::boot(tx, &self.principal, target)? != Some(session.generation)
                || !db::live_boot(tx, target.vm, session.generation, session.wire_boot)?
            {
                return Ok(Err(BackupFault::NotReady));
            }
            if self.supervisor.fence_fresh_intent(&fenced) {
                return Ok(Err(BackupFault::NotReady));
            }
            let admitted = db::admit_backup(
                tx,
                &self.principal,
                target,
                request_id,
                session.generation,
                session.wire_boot,
                self.supervisor.controller.compose_now()?,
                |tx, staging_bytes| {
                    #[cfg(test)]
                    self.supervisor.during_static_admission();
                    self.supervisor.controller.validate_compose_backup_disk(
                        tx,
                        self.supervisor.compose_backup.capacity(),
                        staging_bytes,
                    )
                },
            )?;
            self.supervisor.commit_fresh_intent(&fenced)?;
            Ok(admitted)
        });
        let admission = admission.map_err(|error| fresh_fault(&fenced, error))?;
        match admission {
            Ok(intent) => Ok(intent),
            Err(BackupFault::NotFound) => Err(NOT_FOUND),
            Err(BackupFault::NotReady) => Err(fenced
                .get()
                .or(static_refusal)
                .map_or(NOT_READY, |r| Fault::new(native_reason(r)))),
            Err(BackupFault::Busy) => Err(Refusal::Busy.into()),
            Err(BackupFault::BackupLimit) => Err(Refusal::BackupLimit.into()),
            Err(BackupFault::Disk) => Err(Refusal::Disk.into()),
            Err(BackupFault::RecoveryRequired) => Err(Refusal::ComposeRecoveryRequired.into()),
            Err(BackupFault::StaleKey) => Err(Refusal::StaleKey.into()),
            Err(BackupFault::ReplayFull) => Err(Refusal::ReplayFull.into()),
            Err(BackupFault::KeyCollision) => Err(Refusal::KeyCollision.into()),
        }
    }

    pub(super) fn compose_backup_dispatch(
        &self,
        gate: &mut Gate,
        mut args: Args,
    ) -> Outcome<Value> {
        use crate::vm::compose_backup::BackupOpStatus;

        let target = Self::compose_target(&mut args)?;
        let request_id = RequestId::parse(&args.get::<String>("request_id")?)?;
        let key = request_id.key;
        args.end()?;

        let store = self.supervisor.controller.compose_store();
        let _ = self.supervisor.compose_backup.reconcile_partials(store);
        let static_refusal = self.supervisor.static_refusal();
        let session = if static_refusal.is_none() {
            self.supervisor.compose_backup.session(target.vm)
        } else {
            None
        };
        #[cfg(test)]
        self.supervisor.after_static_lookup();

        let intent =
            self.admit_compose_backup(&target, request_id, session.as_ref(), static_refusal)?;

        while let Some(joined) = gate.compose_jobs.try_join_next() {
            if !matches!(joined, Ok(Ok(()))) {
                return Err(STATE_UNAVAILABLE);
            }
        }
        if intent.status == BackupOpStatus::Pending
            && self.supervisor.static_refusal().is_none()
            && let Some(session) =
                session.filter(|s| s.generation == intent.generation && s.wire_boot == intent.boot)
        {
            let active = gate.compose_active.clone();
            let id = intent.id;
            let started = active.lock().map_err(|_| STATE_UNAVAILABLE)?.insert(id);
            if started {
                let inventory = self.clone();
                let target_clone = target.clone();
                gate.compose_jobs.spawn(async move {
                    let _running = ComposeRunning { active, id };
                    let supervisor = &inventory.supervisor;
                    supervisor
                        .compose_backup
                        .drive(
                            &supervisor.controller,
                            &inventory.principal,
                            key,
                            &target_clone,
                            session,
                            &supervisor.cancel,
                        )
                        .await
                });
            }
        }

        // Only return opaque backup_id after durable host settlement commits.
        let mut response = json!({
            "operation_id": hex::encode(intent.id),
            "revision": intent.revision,
            "state": intent.status.wire(),
        });
        if intent.status == BackupOpStatus::Succeeded {
            response["backup_id"] = json!(hex::encode(intent.backup_id));
            if let Some(size) = intent.size_bytes {
                response["size_bytes"] = json!(size);
            }
            if let Some(sha) = intent.sha256 {
                response["sha256"] = json!(hex::encode(sha));
            }
        } else if let Some(failure) = &intent.failure {
            response["failure"] = json!(failure);
        }
        Ok(response)
    }
}

struct ComposeRunning {
    active: Arc<Mutex<std::collections::HashSet<Id>>>,
    id: Id,
}

impl Drop for ComposeRunning {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&self.id);
        }
    }
}
