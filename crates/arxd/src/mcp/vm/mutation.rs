use super::{
    Fault, Gate, Mutation, NOT_FOUND, NOT_READY, Outcome, SNAPSHOT_DELETE_RETIRING, VmInventory,
    WEB_RECIPE_ID, Work, native_reason, receipt, static_subject,
};
use crate::vm::{ForegroundSubject, PUBLISH_ACTION, Precheck, Refusal, Subject};
use serde_json::Value;
use sha2::{Digest, Sha256};

impl VmInventory {
    fn mutate_snapshot(&self, gate: &mut Gate, action: i64, request: Mutation) -> Outcome<Value> {
        let controller = &self.supervisor.controller;
        let Work::Snapshot(snapshot) = &request.work else {
            unreachable!("mutate_snapshot called for non-snapshot work");
        };
        let result =
            controller.foreground_snapshot_precheck(&self.principal, request.id, snapshot)?;
        let is_static = match result {
            Ok(is_static) => is_static,
            Err(crate::store::vm::snapshot::Refused::Retiring)
                if matches!(snapshot, crate::vm::snapshot::Request::Delete(_)) =>
            {
                return self.refuse(action, request.vm(), SNAPSHOT_DELETE_RETIRING);
            }
            Err(reason) => {
                return self.refuse(action, request.vm(), reason.reason().into());
            }
        };
        let route = if is_static {
            let Some(proof) = self
                .supervisor
                .publisher
                .snapshot_route(request.id)
                .filter(|proof| proof.vm() == request.id)
            else {
                return self.refuse(
                    action,
                    request.vm(),
                    Refusal::SnapshotPublishNotQuiesced.into(),
                );
            };
            Some(proof)
        } else {
            None
        };
        #[cfg(test)]
        if let Some(fixture) = &mut gate.fixture {
            return fixture.snapshot(self, action, request, route);
        }
        let _route = route;
        #[cfg(all(windows, target_arch = "x86_64"))]
        if !is_static && let Some(selected) = &self.supervisor.selected_test {
            return selected.dispatch(self, gate, action, request);
        }
        let _ = gate;
        self.refuse(
            action,
            request.vm(),
            Fault::new(native_reason(self.supervisor.native_refusal)),
        )
    }

    fn replay_subject<'a>(
        request: &'a Mutation,
        recipe: &'a str,
        digest: Option<[u8; 32]>,
    ) -> Subject<'a> {
        match &request.work {
            Work::Build => Subject::Recipe(recipe, digest),
            Work::StaticCreate(name) => static_subject(request.id, name),
            Work::Create(ttl) => Subject::Template(
                request.id,
                Sha256::new()
                    .chain_update(b"arxcovo.clone.ttl.v1\0")
                    .chain_update(ttl.to_be_bytes())
                    .finalize()
                    .into(),
            ),
            Work::Snapshot(snapshot) => snapshot.binding(request.id),
            _ => Subject::Vm(request.id),
        }
    }

    pub(super) fn mutate(&self, gate: &mut Gate, action: i64, request: Mutation) -> Outcome<Value> {
        let controller = &self.supervisor.controller;
        if action == PUBLISH_ACTION && !gate.allow_agent_public_sites {
            return self.refuse(action, request.vm(), Refusal::PublicSitesDisabled.into());
        }
        let recipe = hex::encode(request.id);
        let configured = self
            .supervisor
            .recipes
            .iter()
            .flatten()
            .find(|(id, _)| *id == request.id);
        let digest = configured.and_then(|(_, digest)| *digest);
        let web_digest = self
            .supervisor
            .recipes
            .iter()
            .flatten()
            .find(|(id, _)| *id == WEB_RECIPE_ID)
            .and_then(|(_, digest)| *digest);
        let subject = Self::replay_subject(&request, &recipe, digest);
        let replay = controller.foreground_replay(&self.principal, request.key, subject, action);
        match replay {
            Ok(Ok(Some(replay))) => {
                #[cfg(test)]
                if let Some(installed) = &gate.installed {
                    installed.operation(self, replay.operation.id)?;
                }
                return Ok(receipt(replay.operation.id, replay.lease_end));
            }
            Ok(Ok(None)) => {}
            Ok(Err(reason)) => return self.refuse(action, request.vm(), reason.into()),
            Err(error) => return Err(error.into()),
        }
        #[cfg(test)]
        if let Some(installed) = &gate.installed {
            if let Err(reason) = installed.subject(self, &request) {
                return self.refuse(action, None, reason);
            }
            if !matches!(request.work, Work::Stop) && !installed.available(&self.supervisor, gate) {
                return self.refuse(action, request.vm(), Refusal::QualificationMissing.into());
            }
        }
        // Scope and subject state precede native or fixture eligibility.
        let subject = match &request.work {
            Work::Build if digest.is_none() => {
                return self.refuse(
                    action,
                    None,
                    if configured.is_some() {
                        Refusal::RecipeUnqualified.into()
                    } else {
                        NOT_FOUND
                    },
                );
            }
            Work::StaticCreate(_) => {
                if let Err(reason) = controller.foreground_static_template(
                    request.id,
                    web_digest,
                    self.supervisor
                        .static_selection()
                        .map(|selected| selected.recipe().recipe_sha256),
                )? {
                    return self.refuse(action, None, reason.into());
                }
                None
            }
            Work::Build => None,
            Work::Create(_) => Some(ForegroundSubject::Template(request.id)),
            Work::Start => Some(ForegroundSubject::Start(request.id)),
            Work::Stop => Some(ForegroundSubject::Stop(request.id)),
            Work::Script(..) => Some(ForegroundSubject::Script(request.id)),
            Work::Extend(_) => Some(ForegroundSubject::Extend {
                vm: request.id,
                selected_test_installed: self.supervisor.has_selected_test(),
            }),
            Work::Publish | Work::Unpublish => return self.publication(gate, action, &request),
            Work::Snapshot(_) => return self.mutate_snapshot(gate, action, request),
        };
        if let Some(subject) = subject
            && let Err(reason) = controller.foreground_precheck(&self.principal, subject)?
        {
            let reason = match reason {
                Precheck::Refused(reason) => reason.into(),
                Precheck::NotReady => NOT_READY,
            };
            return self.refuse(action, request.vm(), reason);
        }
        #[cfg(test)]
        if gate.installed.is_some() {
            return self.dispatch_non_static(gate, action, request, digest);
        }
        if self.is_static_effect(&request)? {
            return self.static_effect(gate, action, request, digest);
        }
        self.dispatch_non_static(gate, action, request, digest)
    }

    fn is_static_effect(&self, request: &Mutation) -> anyhow::Result<bool> {
        let controller = &self.supervisor.controller;
        Ok(match request.work {
            Work::StaticCreate(_) => true,
            Work::Build => {
                request.id == WEB_RECIPE_ID
                    || self.supervisor.recipes[3].is_some_and(|(id, _)| id == request.id)
            }
            Work::Start | Work::Stop | Work::Script(..) | Work::Extend(_) => !controller
                .foreground_static_rows(&self.principal, Some(request.id), None, 1)?
                .is_empty(),
            _ => false,
        })
    }

    fn dispatch_non_static(
        &self,
        gate: &mut Gate,
        action: i64,
        request: Mutation,
        digest: Option<[u8; 32]>,
    ) -> Outcome<Value> {
        // A current TEST run owner serves its scripts on the owned channel.
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Work::Script(script, timeout) = &request.work
            && let Some(result) = self.script_subject(action, &request, script, *timeout)
        {
            return result;
        }
        #[cfg(test)]
        if let Some(fixture) = &mut gate.fixture {
            return fixture.admit(self, action, request, digest);
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(selected) = &self.supervisor.selected_test {
            return selected.dispatch(self, gate, action, request);
        }
        let _ = (gate, digest);
        self.refuse(
            action,
            request.vm(),
            Fault::new(native_reason(self.supervisor.native_refusal)),
        )
    }

    fn static_effect(
        &self,
        gate: &mut Gate,
        action: i64,
        request: Mutation,
        digest: Option<[u8; 32]>,
    ) -> Outcome<Value> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if matches!(request.work, Work::Stop)
            && let Some(selected) = self.supervisor.static_selection()
            && self
                .supervisor
                .static_runs
                .with_entry(request.id, |run| run.is_some())?
        {
            // A watch that has already retired cannot block an owned stop.
            return selected.dispatch(self, gate, action, request);
        }
        if let Some(reason) = self.supervisor.static_refusal() {
            return self.refuse(action, request.vm(), Fault::new(native_reason(reason)));
        }
        #[cfg(test)]
        if let Some(fixture) = &mut gate.fixture {
            return fixture.admit(self, action, request, digest);
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(selected) = self.supervisor.static_selection() {
            return selected.dispatch(self, gate, action, request);
        }
        let _ = (gate, digest);
        self.refuse(
            action,
            request.vm(),
            Fault::new(native_reason(self.supervisor.native_refusal)),
        )
    }
}
