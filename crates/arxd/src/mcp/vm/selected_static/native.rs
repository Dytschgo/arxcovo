//! Admission and owned worker lifetime for the selected static recipe.
use super::super::{
    Admission, Arc, BuildAdmission, BuildRequest, Completion, Controller, CopyFailure, DiskClaim,
    Duration, FailureReason, Fault, Gate, HostObservation, Id, Mutation, NOT_FOUND, NOT_READY,
    NativeRefusal, Operation, Origin, Outcome, PendingOperation, Refusal, Request, RequestId,
    STATE_UNAVAILABLE, Shutdown, Supervisor, Value, VmInventory, WEB_RECIPE_ID, Work, compose,
    native_reason, receipt, static_subject,
};
#[cfg(test)]
use super::super::{ForegroundClock, StaticState, Status, VmController, VmPolicy};
use super::{Hash, SelectedStatic, Source};
use crate::store::vm::Binding;
use crate::vm::{
    public_egress::BoundEgress,
    qualification::{StaticDossier, StaticMachine, StaticRecipe, TEST_RESOURCES},
    runtime::StopDisposition,
    static_web::FullCopyReservation,
};
use std::sync::OnceLock;
use tokio::{runtime::Builder, sync::mpsc};

const GIB: u64 = 1 << 30;
const COPY_CEILING: u64 = 34 * GIB;
const RETAINED: DiskClaim = DiskClaim {
    images: COPY_CEILING,
    metadata: 4096,
    staging: 0,
};
const TRANSIENT: DiskClaim = DiskClaim {
    images: COPY_CEILING,
    metadata: 4096,
    staging: 128 << 20,
};

pub(in crate::mcp::vm) struct Run {
    stop: mpsc::UnboundedSender<PendingOperation>,
    origin: OnceLock<Origin>,
}

impl Run {
    pub(in crate::mcp::vm) fn origin(&self) -> Option<&Origin> {
        self.origin.get()
    }
}

impl SelectedStatic {
    fn dossier(&self) -> Option<&StaticDossier> {
        match &self.0 {
            Source::Native(dossiers) => dossiers.iter().find(|lane| lane.require_current().is_ok()),
            #[cfg(test)]
            Source::Fixture(_) => None,
        }
    }

    fn launch_dossier(&self, egress: BoundEgress) -> Result<&StaticDossier, NativeRefusal> {
        let BoundEgress::Policy(mode) = egress else {
            return self.dossier().ok_or(NativeRefusal::NetworkFenceUnverified);
        };
        let lane = match &self.0 {
            Source::Native(dossiers) => dossiers.iter().find(|lane| lane.mode() == mode),
            #[cfg(test)]
            Source::Fixture(_) => None,
        }
        .ok_or(crate::vm::public_egress::EgressRefusal::ModeUnqualified)?;
        lane.admits(mode)?;
        Ok(lane)
    }

    pub(in crate::mcp::vm) fn runtime_current(
        dossier: &StaticDossier,
        supervisor: &Supervisor,
    ) -> Result<(), NativeRefusal> {
        if dossier.retirement().is_cancelled() {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        let m4 = supervisor
            .selected_test
            .as_ref()
            .ok_or(NativeRefusal::QualificationMissing)?;
        supervisor
            .custody
            .as_ref()
            .ok_or(NativeRefusal::PathCustodyUnverified)?
            .verify()
            .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
        StaticMachine {
            m4: m4.native_source(),
            dossier,
            cancel: &supervisor.cancel,
            release: supervisor.track_release(),
        }
        .require_current()
    }

    pub(in crate::mcp::vm) fn native_web_digest(&self) -> Option<Hash> {
        Some(StaticRecipe::Web.identity(self.dossier()?).recipe_sha256)
    }

    fn dispatch_build(
        caller: &VmInventory,
        gate: &mut Gate,
        dossier: &StaticDossier,
        machine: &StaticMachine<'_>,
        target: (i64, Option<Id>, RequestId, Id),
    ) -> Outcome<Value> {
        let (action, subject, key, id) = target;
        let supervisor = &caller.supervisor;
        let controller = &supervisor.controller;
        let principal = caller.principal.as_str();
        let recipe = if id == WEB_RECIPE_ID {
            StaticRecipe::Web
        } else {
            StaticRecipe::Compose
        };
        let selected = recipe.identity(dossier);
        if id != selected.recipe_id {
            return caller.refuse(action, subject, NOT_FOUND);
        }
        let host = machine
            .live()
            .map(|(_, host)| host)
            .map_err(|reason| Fault::new(native_reason(reason)))?;
        let name = hex::encode(id);
        let spec = BuildRequest {
            principal,
            key,
            recipe: &name,
            digest: selected.recipe_sha256,
            retained: RETAINED,
            transient: TRANSIENT,
        };
        let golden = controller
            .selected_golden(selected)?
            .filter(|golden| machine.check_golden(golden));
        let (slots, worker, reference) =
            match controller.admit_build(spec, host, TEST_RESOURCES, |template, slots| {
                golden
                    .filter(|golden| golden.template() == template && golden.slots() == slots)
                    .map(|golden| golden.evidence())
            })?? {
                BuildAdmission::Existing(reference) => return Ok(receipt(reference.id, None)),
                BuildAdmission::Fresh(slots, worker, reference) => (*slots, worker, reference),
            };
        let held = match supervisor.test_staging.register(slots.id, ()) {
            Ok(held) => held,
            Err(reason) => {
                controller.fail_build(&worker, slots, true)?;
                return Err(reason);
            }
        };
        let principal = principal.to_owned();
        gate.spawn_test_blocking(
            supervisor,
            held,
            |_| {},
            move |supervisor| {
                let machine = installed(supervisor, BoundEgress::Restricted)?;
                let controller = &supervisor.controller;
                let spec = BuildRequest {
                    principal: &principal,
                    recipe: &name,
                    key,
                    digest: selected.recipe_sha256,
                    retained: RETAINED,
                    transient: TRANSIENT,
                };
                let Ok(runtime) = worker_runtime() else {
                    return controller.fail_build(&worker, slots, true);
                };
                runtime.block_on(machine.build(
                    controller,
                    &worker,
                    slots,
                    spec,
                    recipe,
                    &supervisor.test_generations,
                ))
            },
        );
        Ok(receipt(reference.id, None))
    }

    fn dispatch_static_create(
        caller: &VmInventory,
        gate: &mut Gate,
        dossier: &StaticDossier,
        machine: &StaticMachine<'_>,
        target: (i64, Option<Id>, RequestId, Id),
        name: &crate::vm::static_web::StaticName,
    ) -> Outcome<Value> {
        let (action, subject, key, id) = target;
        let supervisor = &caller.supervisor;
        let controller = &supervisor.controller;
        let principal = caller.principal.as_str();
        let host = machine
            .live()
            .map(|(_, host)| host)
            .map_err(|reason| Fault::new(native_reason(reason)))?;
        let mut source = None;
        for recipe in [StaticRecipe::Web, StaticRecipe::Compose] {
            if let Some(golden) = controller
                .selected_golden(recipe.identity(dossier))?
                .filter(|golden| golden.template() == id)
            {
                source = Some(golden);
                break;
            }
        }
        let Some(golden) = source else {
            return caller.refuse(action, subject, NOT_FOUND);
        };
        let [disk, vars] = golden.evidence();
        let charge = FullCopyReservation {
            qcow2_bytes: disk.pin.size,
            qcow2_growth_bytes: COPY_CEILING.saturating_sub(disk.pin.size),
            vars_bytes: vars.pin.size,
            staging_bytes: 4096,
            metadata_bytes: 4096,
        }
        .checked_claim()
        .ok_or(STATE_UNAVAILABLE)?;
        let binding = Binding {
            principal,
            key,
            subject: static_subject(id, name),
            action,
        };
        let (vm, slots, worker, reference) = match controller.admit_static(
            &binding,
            name,
            id,
            (golden.slots(), golden.evidence()),
            (
                StaticRecipe::Web.identity(dossier).recipe_sha256,
                Some(&dossier.evidence),
            ),
            charge,
            host,
            TEST_RESOURCES,
        )? {
            Ok(admitted) => admitted,
            Err(reason) => return caller.refuse(action, subject, reason.into()),
        };
        let held = match supervisor.test_staging.register(vm, ()) {
            Ok(held) => held,
            Err(reason) => {
                controller.finish_static(
                    &worker,
                    slots,
                    Err(CopyFailure::untouched(FailureReason::Cancelled)),
                )?;
                return Err(reason);
            }
        };
        gate.spawn_test_blocking(
            supervisor,
            held,
            |_| {},
            move |supervisor| {
                installed(supervisor, BoundEgress::Restricted)?.copy(
                    &supervisor.controller,
                    &worker,
                    slots,
                    &golden,
                )
            },
        );
        Ok(receipt(reference.id, None))
    }

    fn dispatch_start(
        &self,
        caller: &VmInventory,
        gate: &mut Gate,
        dossier: &StaticDossier,
        machine: StaticMachine<'_>,
        target: (i64, Option<Id>, RequestId, Id),
    ) -> Outcome<Value> {
        let (action, subject, key, id) = target;
        let supervisor = &caller.supervisor;
        let controller = &supervisor.controller;
        let principal = caller.principal.as_str();
        let unavailable = |reason| Fault::new(native_reason(reason));
        let Some(row) = controller
            .foreground_static_rows(principal, Some(id), None, 1)?
            .pop()
        else {
            return caller.refuse(action, subject, NOT_FOUND);
        };
        let recipe = [StaticRecipe::Web, StaticRecipe::Compose]
            .into_iter()
            .find(|recipe| row.provenance.recipe_digest == recipe.identity(dossier).recipe_sha256)
            .ok_or_else(|| unavailable(NativeRefusal::QualificationMissing))?;
        if recipe != StaticRecipe::Compose
            && supervisor
                .static_private_routes
                .as_ref()
                .is_some_and(|routes| routes.applies_to(id))
        {
            return caller.refuse(action, subject, Refusal::RecipeUnqualified.into());
        }
        // ADR 0087: bind this VM's own egress selection before any
        // admission. A selection the recipe cannot run is refused,
        // and a mode the dossier holds no qualified policy for fails
        // closed; neither falls back to another network.
        let Ok(egress) = supervisor.static_egress.bind(id, recipe.network()) else {
            return caller.refuse(action, subject, Refusal::RecipeUnqualified.into());
        };
        let dossier = self.launch_dossier(egress).map_err(unavailable)?;
        let (_, host) = StaticMachine { dossier, ..machine }
            .live()
            .map_err(unavailable)?;
        let (stop, stops) = mpsc::unbounded_channel();
        let run = Arc::new(Run {
            stop,
            origin: OnceLock::new(),
        });
        let held = supervisor.static_runs.register(id, run.clone())?;
        let vm_request = Request {
            principal,
            vm: id,
            request_id: key,
            operation: Operation::Start,
            disk: DiskClaim::default(),
        };
        let worker = match controller.admit(&vm_request, host, TEST_RESOURCES)? {
            Admission::Admitted(worker) => worker,
            Admission::Existing(prior) => {
                return Ok(receipt(
                    controller.foreground_operation_ref(principal, prior.activity_id)?,
                    None,
                ));
            }
            Admission::Refused(reason) => return Err(reason.into()),
        };
        let public = controller.foreground_operation_ref(principal, worker.activity_id())?;
        let principal = principal.to_owned();
        gate.spawn_test_blocking(
            supervisor,
            held,
            move |supervisor| {
                let _ = supervisor.controller.static_run_lost(id);
            },
            move |supervisor| {
                let Ok(runtime) = worker_runtime() else {
                    return supervisor
                        .controller
                        .finish(&worker, Completion::Failed)
                        .map(|_| ());
                };
                runtime.block_on(run_static(
                    supervisor,
                    run,
                    stops,
                    id,
                    &principal,
                    (recipe, egress),
                    &worker,
                ))
            },
        );
        Ok(receipt(public, None))
    }

    fn dispatch_stop(caller: &VmInventory, key: RequestId, id: Id) -> Outcome<Value> {
        let supervisor = &caller.supervisor;
        let controller = &supervisor.controller;
        let principal = caller.principal.as_str();
        let target = supervisor
            .static_runs
            .with_entry(id, crate::mcp::vm::owned_worker::clone_entry)?
            .filter(|run| run.origin.get().is_some())
            .ok_or(NOT_READY)?;
        let stopped = HostObservation {
            owner_idle: None,
            logical_cpus: None,
            available_ram: None,
            capacity: None,
        };
        let vm_request = Request {
            principal,
            vm: id,
            request_id: key,
            operation: Operation::Stop,
            disk: DiskClaim::default(),
        };
        let worker = match controller.admit(&vm_request, stopped, TEST_RESOURCES)? {
            Admission::Admitted(worker) => worker,
            Admission::Existing(prior) => {
                return Ok(receipt(
                    controller.foreground_operation_ref(principal, prior.activity_id)?,
                    None,
                ));
            }
            Admission::Refused(reason) => return Err(reason.into()),
        };
        let public = controller.foreground_operation_ref(principal, worker.activity_id())?;
        if let Err(failed) = target.stop.send(worker) {
            controller.finish(&failed.0, Completion::CleanupUnconfirmed)?;
        }
        Ok(receipt(public, None))
    }

    pub(in crate::mcp::vm) fn dispatch(
        &self,
        caller: &VmInventory,
        gate: &mut Gate,
        action: i64,
        request: Mutation,
    ) -> Outcome<Value> {
        let supervisor = &caller.supervisor;
        let subject = request.vm();
        let m4 = supervisor.selected_test.as_ref().ok_or(STATE_UNAVAILABLE)?;
        let dossier = self.dossier().ok_or(STATE_UNAVAILABLE)?;
        let machine = StaticMachine {
            m4: m4.native_source(),
            dossier,
            cancel: &supervisor.cancel,
            release: supervisor.track_release(),
        };
        gate.test_workers_open(supervisor)?;
        let Mutation { key, id, work } = request;
        let target = (action, subject, key, id);
        match work {
            Work::Build => Self::dispatch_build(caller, gate, dossier, &machine, target),
            Work::StaticCreate(name) => {
                Self::dispatch_static_create(caller, gate, dossier, &machine, target, &name)
            }
            Work::Start => self.dispatch_start(caller, gate, dossier, machine, target),
            Work::Stop => Self::dispatch_stop(caller, key, id),
            _ => caller.refuse(action, subject, Refusal::Disabled.into()),
        }
    }
}

fn worker_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    Builder::new_current_thread().enable_all().build()
}

fn installed(supervisor: &Supervisor, egress: BoundEgress) -> anyhow::Result<StaticMachine<'_>> {
    let unavailable = || anyhow::anyhow!("qualified static worker unavailable");
    let dossier = supervisor
        .static_selection()
        .ok_or_else(unavailable)?
        .launch_dossier(egress)
        .map_err(|reason| anyhow::anyhow!(native_reason(reason)))?;
    let m4 = supervisor
        .selected_test
        .as_ref()
        .ok_or_else(unavailable)?
        .native_source();
    Ok(StaticMachine {
        m4,
        dossier,
        cancel: &supervisor.cancel,
        release: supervisor.track_release(),
    })
}

async fn activate_static_boot(
    supervisor: &Supervisor,
    vm: Id,
    recipe: StaticRecipe,
    worker: &PendingOperation,
    route: &Shutdown,
    transport: (
        &mut Option<tokio::net::windows::named_pipe::NamedPipeClient>,
        &Origin,
        u64,
    ),
    current: impl Fn() -> bool + Copy,
) -> anyhow::Result<Option<crate::vm::guest::ComposeChannel>> {
    let (pipe, origin, wire_boot) = transport;
    let controller = &supervisor.controller;
    if recipe == StaticRecipe::Compose {
        let pipe = pipe.take().expect("the boot owns one serial pipe");
        let sessions = tokio::select! {
            biased;
            () = route.cancelled() => anyhow::bail!("static route retired"),
            () = supervisor.cancel.cancelled() => anyhow::bail!("static boot cancelled"),
            sessions = tokio::time::timeout_at(
                worker.deadline().into(),
                compose::PreparedStaticSessions::negotiate(pipe, origin, wire_boot),
            ) => sessions??,
        };
        if let Some(routes) = supervisor
            .static_private_routes
            .as_ref()
            .filter(|routes| routes.applies_to(vm))
        {
            tokio::select! {
                biased;
                () = supervisor.cancel.cancelled() => anyhow::bail!("static boot cancelled"),
                installed = tokio::time::timeout_at(
                    worker.deadline().into(),
                    sessions.install_private_routes(vm, routes, current),
                ) => installed??,
            }
        }
        let channel = sessions.activate(
            controller,
            worker,
            &supervisor.compose,
            &supervisor.compose_backup,
            vm,
            current,
        )?;
        Ok(Some(channel))
    } else {
        controller.finish_static_web_start(worker, vm, origin, current)?;
        Ok(None)
    }
}

async fn wait_static_stop(
    stops: &mut mpsc::UnboundedReceiver<PendingOperation>,
    route: &Shutdown,
    cancel: &Shutdown,
    channel: Option<&crate::vm::guest::ComposeChannel>,
    current: impl Fn() -> bool,
) -> Option<PendingOperation> {
    loop {
        tokio::select! {
            biased;
            worker = stops.recv() => return worker,
            () = route.cancelled() => return None,
            () = cancel.cancelled() => return None,
            () = tokio::time::sleep(Duration::from_secs(1)) => {
                if !current() || channel.is_some_and(|channel| !channel.is_open()) {
                    return None;
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the worker owns one admitted static boot"
)]
async fn run_static(
    supervisor: &Supervisor,
    run: Arc<Run>,
    mut stops: mpsc::UnboundedReceiver<PendingOperation>,
    vm: Id,
    principal: &str,
    (recipe, egress): (StaticRecipe, BoundEgress),
    worker: &PendingOperation,
) -> anyhow::Result<()> {
    let machine = installed(supervisor, egress)?;
    let controller = &supervisor.controller;
    let Ok((workspace, pair, generation)) = machine.hold_static(principal, vm, recipe) else {
        return controller
            .finish(worker, Completion::CleanupUnconfirmed)
            .map(|_| ());
    };
    let Ok(started) = machine
        .start(
            &workspace,
            pair,
            generation,
            recipe,
            egress,
            worker.deadline(),
        )
        .await
    else {
        return controller
            .finish(worker, Completion::CleanupUnconfirmed)
            .map(|_| ());
    };
    let boot = started.boot;
    let origin = started.origin;
    let route = machine.dossier.retirement();
    // ADR 0087 PR 4a: a host-port boot also ends when its registry is lost.
    let registry = (recipe == StaticRecipe::Compose)
        .then(|| machine.dossier.registry_lost())
        .flatten();
    let current = || {
        !supervisor.cancel.is_cancelled()
            && !route.is_cancelled()
            && !registry.as_ref().is_some_and(Shutdown::is_cancelled)
            && machine.dossier.require_current().is_ok()
            && supervisor
                .custody
                .as_ref()
                .is_some_and(|custody| custody.verify().is_ok())
            && boot.current()
    };
    // Keep the attributed transport open for the web guest as well. EOF
    // can end its service and the nginx process in that service's cgroup.
    let mut pipe = Some(started.pipe);
    let activated = activate_static_boot(
        supervisor,
        vm,
        recipe,
        worker,
        &route,
        (&mut pipe, &origin, started.wire_boot),
        current,
    )
    .await;
    let Ok(channel) = activated else {
        origin.retired.retire();
        return boot
            .stop(async |disposition| {
                let settled = controller
                    .finish(worker, Completion::CleanupUnconfirmed)
                    .map(|_| ());
                machine.release.checked(disposition);
                settled
            })
            .await;
    };
    if run.origin.set(origin.clone()).is_err() {
        origin.retired.retire();
        return boot
            .stop(async |disposition| {
                machine.release.checked(disposition);
                anyhow::bail!("duplicate static boot")
            })
            .await;
    }
    let stop = wait_static_stop(
        &mut stops,
        &route,
        &supervisor.cancel,
        channel.as_ref(),
        current,
    )
    .await;
    origin.retired.retire();
    let (ingress_stopped, stop) =
        quiesce_static_boot_ingress(supervisor, vm, &mut stops, stop).await;
    boot.stop(async |disposition| {
        finalize_static_boot_stop(
            supervisor,
            &machine.release,
            vm,
            stop.as_ref(),
            ingress_stopped,
            disposition,
        )
        .await
    })
    .await
}

async fn quiesce_static_boot_ingress(
    supervisor: &Supervisor,
    vm: Id,
    stops: &mut mpsc::UnboundedReceiver<PendingOperation>,
    stop: Option<PendingOperation>,
) -> (bool, Option<PendingOperation>) {
    // Quiesce public ingress before releasing the guest. Reconcile the
    // retired publication under the effects slot before a new boot can start.
    let ingress_stopped = supervisor.publisher.stop_local(Some(vm)).await;
    stops.close();
    let stop = stop.or_else(|| stops.try_recv().ok());
    (ingress_stopped, stop)
}

async fn finalize_static_boot_stop(
    supervisor: &Supervisor,
    release: &crate::vm::runtime::DrainRelease<'_>,
    vm: Id,
    stop: Option<&PendingOperation>,
    ingress_stopped: bool,
    disposition: StopDisposition,
) -> anyhow::Result<()> {
    let controller = &supervisor.controller;
    // After guest release, clear verified DNS ownership before settling
    // an explicit stop when possible.
    if let Some(stop) = stop {
        let _ = tokio::time::timeout_at(
            stop.deadline().into(),
            supervisor.publisher.retire_boot(controller, vm),
        )
        .await;
    }
    let disposition = if ingress_stopped {
        disposition
    } else {
        StopDisposition::ChargedQuarantine
    };
    settle_run(release, controller, vm, stop, disposition)
}

/// Settle one static run's checked release with the drain evidence still owned
/// by the same worker.
fn settle_run(
    release: &crate::vm::runtime::DrainRelease<'_>,
    controller: &Controller,
    vm: Id,
    stop: Option<&PendingOperation>,
    disposition: StopDisposition,
) -> anyhow::Result<()> {
    release.checked(disposition);
    settle_static_stop(controller, vm, stop, disposition)
}

fn settle_static_stop(
    controller: &Controller,
    vm: Id,
    stop: Option<&PendingOperation>,
    disposition: StopDisposition,
) -> anyhow::Result<()> {
    if let Some(stop) = stop {
        let completion = match disposition {
            StopDisposition::CleanRelease => Completion::Succeeded,
            StopDisposition::DirtyRelease => Completion::Failed,
            StopDisposition::ChargedQuarantine => Completion::CleanupUnconfirmed,
        };
        controller.finish(stop, completion)?;
    } else {
        controller.static_run_lost(vm)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
