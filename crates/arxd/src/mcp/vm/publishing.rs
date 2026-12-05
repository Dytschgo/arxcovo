#[cfg(test)]
use super::tests;
use super::{
    Fault, Gate, Mutation, Outcome, SHUTDOWN, Supervisor, ToolName, VmInventory, native_reason,
    parse_id, receipt,
};
use crate::vm::{PUBLISH_ACTION, Refusal, static_web::StaticState};
use rmcp::model::CallToolRequestParams;
use serde_json::Value;
use std::sync::Arc;

impl VmInventory {
    /// Owner revocation for an authenticated `unpublish_site`, with no lock
    /// beyond the activation registry's. Any such call from the principal
    /// that started an active or registered publication of the named VM
    /// cancels it and queues its connector stop at once, whatever its request
    /// key, timestamp or later ledger, pressure or audit outcome. Those decide
    /// only the response and the durable bookkeeping. Another principal never
    /// matches. A failed stop stays retryable: every later owner unpublish and
    /// reaper turn retries it.
    pub(super) fn revoke_early(&self, request: &CallToolRequestParams) {
        if request.name.as_ref() != ToolName::Unpublish.name() {
            return;
        }
        let Some(vm) = request
            .arguments
            .as_ref()
            .and_then(|arguments| arguments.get("vm_id"))
            .and_then(Value::as_str)
            .and_then(|id| parse_id(id).ok())
        else {
            return;
        };
        let supervisor = &self.supervisor;
        let obligations = supervisor.publisher.revoke_owned(&self.principal, vm);
        // The old lookup-then-enqueue gap: the obligations are recorded, and
        // only their runners are not yet spawned.
        #[cfg(test)]
        let _gap = supervisor
            .stall_revoked
            .lock()
            .ok()
            .and_then(|mut stall| stall.take())
            .map(tests::StallHook::enter);
        supervisor.spawn_stops(obligations);
    }

    fn prepare_publish(
        &self,
        gate: &Gate,
        action: i64,
        vm: crate::vm::Id,
        row: &crate::store::vm::static_vm::StaticRow,
    ) -> Outcome<(
        crate::store::vm::publish::Intent,
        crate::vm::runtime::publication::Prepared,
        crate::vm::runtime::publication::Origin,
    )> {
        let refuse = |reason: Refusal| self.refuse(action, Some(vm), reason.into());
        let supervisor = &self.supervisor;
        let controller = &supervisor.controller;
        let Some(profile) = gate.publish_profile.as_ref() else {
            return refuse(Refusal::PublishCredentialMissing);
        };
        if !profile.target(supervisor.host_id, &row.name) {
            return refuse(Refusal::PublishTargetMismatch);
        }
        if let Some(reason) = supervisor.static_refusal() {
            return self.refuse(action, Some(vm), Fault::new(native_reason(reason)));
        }
        if row.state != StaticState::Running {
            return refuse(Refusal::NotReady);
        }
        let Some(origin) = supervisor.publication_origin(gate, vm)? else {
            return refuse(Refusal::NotReady);
        };
        if origin.retired.is_retired() {
            return refuse(Refusal::NotReady);
        }
        if !profile.has_routes()
            && supervisor.static_selection().is_some_and(|selection| {
                selection.recipe().recipe_sha256 == row.provenance.recipe_digest
            })
        {
            return refuse(Refusal::PublishTargetMismatch);
        }
        let intent = profile.intent(vm, &origin)?;
        let session = supervisor.compose.session(vm);
        let credentials = match supervisor.publisher.prepare(profile, session, &origin) {
            Ok(credentials) => credentials,
            // A restart can lose the routed session while DNS ownership
            // is still pending. Preserve the durable cleanup refusal.
            Err(Refusal::NotReady) if controller.publication_intent()?.is_some() => {
                return refuse(Refusal::PublishCleanupPending);
            }
            Err(reason) => return refuse(reason),
        };
        Ok((intent, credentials, origin))
    }

    pub(super) fn publication(
        &self,
        gate: &mut Gate,
        action: i64,
        request: &Mutation,
    ) -> Outcome<Value> {
        let vm = request.id;
        let refuse = |reason: Refusal| self.refuse(action, Some(vm), reason.into());
        let publish = action == PUBLISH_ACTION;
        let supervisor = &self.supervisor;
        let controller = &supervisor.controller;
        let mut owned = controller.foreground_static_rows(&self.principal, Some(vm), None, 1)?;
        let Some(row) = owned.pop() else {
            return refuse(Refusal::NotFound);
        };
        // A failed worker leaves its durable intent and receipt to the reaper,
        // which reconciles both. Only a live connector whose stop is still
        // unconfirmed closes publish admission, and a later confirmed stop
        // reopens it.
        while let Some(joined) = gate.publish_jobs.try_join_next() {
            supervisor.publisher.record_join(&joined);
        }
        supervisor.reap_stops();
        if publish && supervisor.publisher.stop_unconfirmed() {
            return refuse(Refusal::StateUnavailable);
        }
        // Publish needs the free effects slot. Unpublish never waits here: its
        // revocation already ran before the gate, and its worker queues for
        // the slot.
        let slot = if publish {
            let Some(slot) = supervisor.publisher.claim() else {
                return refuse(Refusal::Busy);
            };
            Some(slot)
        } else {
            None
        };
        let prepared = if publish {
            Some(self.prepare_publish(gate, action, vm, &row)?)
        } else {
            None
        };
        let cleanup_origin = if publish {
            None
        } else {
            supervisor.publication_origin(gate, vm)?
        };
        let publisher = &supervisor.publisher;
        // Registered before the admission transaction, so an owner unpublish
        // that races it still revokes this activation.
        let activation = match prepared
            .as_ref()
            .map(|(intent, _, _)| publisher.register(vm, &self.principal, &intent.nonce))
        {
            // Sealed for shutdown after the fence check above.
            Some(None) => return Err(SHUTDOWN),
            registered => registered.flatten(),
        };
        #[cfg(test)]
        let _registered = supervisor
            .stall_admission
            .lock()
            .ok()
            .and_then(|mut stall| stall.take())
            .map(tests::StallHook::enter);
        let mut workers = publisher.workers();
        let admitted = controller.admit_publication(
            &self.principal,
            request.key,
            vm,
            prepared.as_ref().map(|(intent, _, _)| (intent, &row.name)),
        );
        let operation = match admitted {
            Ok(Ok(operation)) => operation,
            refused => {
                drop(workers);
                if let Some(ticket) = &activation {
                    publisher.abandon(ticket.generation);
                }
                return match refused {
                    Ok(Err(reason)) => refuse(reason),
                    Err(error) => Err(error.into()),
                    Ok(Ok(_)) => unreachable!("admitted above"),
                };
            }
        };
        workers.insert(operation.receipt.activity_id);
        drop(workers);
        let tracked = Tracked(supervisor.clone(), operation.receipt.activity_id);
        if let Some(ticket) = &activation {
            publisher.admitted(ticket.generation);
        } else {
            // The admitted unpublish committed `revoking`: revoke again for an
            // activation admitted between the early check and this point.
            let obligations = publisher.revoke(vm);
            supervisor.spawn_stops(obligations);
        }
        let supervisor = supervisor.clone();
        let operation_id = operation.id;
        let job = match (prepared, activation) {
            (Some((intent, credentials, origin)), Some(ticket)) => {
                PublicationJob::Publish(Box::new(PublishJob {
                    slot,
                    intent,
                    credentials,
                    origin,
                    ticket,
                }))
            }
            _ => PublicationJob::Unpublish { cleanup_origin },
        };
        spawn_publication_job(gate, supervisor, operation, vm, tracked, job);
        Ok(receipt(operation_id, None))
    }
}

struct PublishJob {
    slot: Option<tokio::sync::OwnedMutexGuard<()>>,
    intent: crate::store::vm::publish::Intent,
    credentials: crate::vm::runtime::publication::Prepared,
    origin: crate::vm::runtime::publication::Origin,
    ticket: crate::vm::runtime::publication::Ticket,
}

enum PublicationJob {
    Publish(Box<PublishJob>),
    Unpublish {
        cleanup_origin: Option<crate::vm::runtime::publication::Origin>,
    },
}

fn spawn_publication_job(
    gate: &mut Gate,
    supervisor: Arc<Supervisor>,
    operation: crate::vm::OperationRef,
    vm: crate::vm::Id,
    tracked: Tracked,
    job: PublicationJob,
) {
    gate.publish_jobs.spawn(async move {
        let _tracked = tracked;
        match job {
            PublicationJob::Publish(publish) => {
                let PublishJob {
                    slot,
                    intent,
                    credentials,
                    origin,
                    ticket,
                } = *publish;
                let _slot = slot;
                supervisor
                    .publisher
                    .publish(
                        &supervisor.controller,
                        operation,
                        intent,
                        credentials,
                        origin,
                        &ticket,
                        &supervisor.cancel,
                    )
                    .await
            }
            PublicationJob::Unpublish { cleanup_origin } => {
                supervisor
                    .publisher
                    .unpublish(
                        &supervisor.controller,
                        operation,
                        vm,
                        cleanup_origin.as_ref(),
                        &supervisor.cancel,
                    )
                    .await
            }
        }
    });
}

/// Keeps a publication receipt in the live-worker set until its worker
/// exits, however it exits.
struct Tracked(Arc<Supervisor>, i64);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.publisher.untrack(self.1);
    }
}
