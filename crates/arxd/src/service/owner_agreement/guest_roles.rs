//! ADR 0101 proof 2 only. Two different test-linked ELF builds. There is
//! deliberately no ambient entry point, endpoint argument or evidence source.
#![forbid(unsafe_code)]

use super::*;
use crate::service::{
    config::{
        ServiceConfig,
        owner_linux::{LinuxOwnerRequest, preflight_paired_binding},
    },
    layout::Layout,
    preflight::ExecutionUnavailable,
};
use native_transport::{Monotonic, NativeKernel, Pidfd};
use owner_paths::OwnerResolver;
use provider::{LOGIN, Live, Scope, Witness};

#[path = "guest_channel.rs"]
pub mod channel;
#[path = "guest_provider.rs"]
pub mod provider;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Control,
    Changed,
}

impl Boot {
    fn operations(self) -> &'static [Operation] {
        use Operation::{Bind, Preflight, Revalidate};
        match self {
            Self::Control => &[Bind, Revalidate, Preflight],
            Self::Changed => &[Bind, Preflight],
        }
    }
}

/// Attest direct unprivileged launch, exec prevention, protected endpoint
/// and sole fresh boot ledger before any bind/connect. An independent outer
/// watchdog must already cover startup, operation gaps and final rendezvous.
/// Per-call Evidence::enforce guards cover all blocking work inside Resolver.
pub trait Supervisor {
    fn start(
        &mut self,
        role: Role,
        boot: Boot,
        view: View<'_>,
        backing: Backing,
    ) -> Observation<()>;
    /// Absolute monotonic cutoffs. On the server this bounds accept too;
    /// the Watch must independently tighten to the authenticated deadline.
    fn cutoff(&mut self, operation: Operation) -> Observation<Ns>;
    /// Rendezvous out of band for this exact last call. Both roles must
    /// have completed all final checks. Missing, stale or late fails closed.
    fn finish(&mut self, last: Scope) -> Observation<()>;
}

pub struct GuestBoot<'a, M, E, F> {
    pub pins: Pins<'a>,
    pub backing: Backing,
    pub manager: M,
    pub evidence: E,
    pub observe: F,
}

/// Private synthetic control bytes only. The harness separately pins their
/// digest after success and carries both across boots under independent custody.
pub enum Trial<'a> {
    Control,
    Changed { prior: &'a [u8], pin: &'a Digest },
}

impl Trial<'_> {
    fn boot(&self) -> Boot {
        match self {
            Self::Control => Boot::Control,
            Self::Changed { .. } => Boot::Changed,
        }
    }
}

pub enum Outcome {
    Bound(Vec<u8>),
    RefusedBoth,
}

// Check both the actual config API result and the internal decision(s).
// Preserve earlier stops such as Manager or Clock for sanitized diagnostics.
fn decisions(resolver: &OwnerResolver<'_>, expected: &[Operation], boot: Boot) -> Checked<()> {
    let actual = resolver.take_decisions();
    if actual.len() != expected.len() {
        return Err(actual
            .into_iter()
            .find_map(|(_, r)| r.err())
            .unwrap_or(Stop::Decision));
    }
    for ((op, decision), &wanted) in actual.into_iter().zip(expected) {
        if op != wanted {
            return Err(Stop::Decision);
        }
        match (boot, decision) {
            (Boot::Control, Ok(()))
            | (Boot::Changed, Err(Stop::Compare(Refusal::Disagreement))) => {}
            (_, Err(e)) => return Err(e),
            (Boot::Changed, Ok(())) => return Err(Stop::Decision),
        }
    }
    Ok(())
}

pub(super) fn drive(
    resolver: &OwnerResolver<'_>,
    trial: Trial<'_>,
    workspace: &str,
) -> Checked<Outcome> {
    use Operation::{Bind, Preflight, Revalidate};
    let layout = Layout::system().map_err(|_| Stop::Enrollment)?;
    Stage::Bind.enter();
    let fresh = ServiceConfig::from_linux_owner_request(
        &LinuxOwnerRequest {
            owner_account: LOGIN,
            client_account: LOGIN,
            workspace,
            environment: &[],
            agents: &[("proof".into(), "a".repeat(64))],
        },
        &layout,
        resolver,
    );
    match trial {
        Trial::Control => {
            // from_linux_owner_request reparses and revalidates the binding.
            decisions(resolver, &[Bind, Revalidate], Boot::Control)?;
            let config = fresh.map_err(|_| Stop::Decision)?;
            Stage::Preflight.enter();
            let result = config.linux_owner_preflight(&layout, resolver);
            decisions(resolver, &[Preflight], Boot::Control)?;
            result.map_err(|_| Stop::Decision)?;
            Ok(Outcome::Bound(
                config.serialized(false).map_err(|_| Stop::Decision)?,
            ))
        }
        Trial::Changed { prior, pin } => {
            decisions(resolver, &[Bind], Boot::Changed)?;
            if fresh.err() != Some(Error::Identity) {
                return Err(Stop::Decision);
            }
            Stage::Preflight.enter();
            let result = preflight_paired_binding(prior, pin, &layout, resolver);
            decisions(resolver, &[Preflight], Boot::Changed)?;
            if result != Err(ExecutionUnavailable::PreflightFailed) {
                return Err(Stop::Decision);
            }
            Ok(Outcome::RefusedBoth)
        }
    }
}

impl<M: Manager<Pidfd>, E: Evidence<Pidfd>, W: Witness, F: FnMut(Scope) -> Observation<W>>
    GuestBoot<'_, M, E, F>
{
    pub fn candidate(self, trial: Trial<'_>, supervisor: &mut impl Supervisor) -> Checked<Outcome> {
        if !cfg!(all(target_env = "musl", target_feature = "crt-static")) {
            return Err(Stop::Enrollment);
        }
        let Self {
            pins,
            backing,
            manager,
            evidence,
            mut observe,
        } = self;
        let view = pins.view;
        let boot = trial.boot();
        backing.validate(&pins)?;
        supervisor.start(Role::Candidate, boot, view, backing)?;
        let mut last = None;
        let mut operations = boot.operations().iter();
        let resolver = OwnerResolver::candidate(
            LOGIN,
            pins,
            backing,
            manager,
            evidence,
            |op| {
                if operations.next() != Some(&op) {
                    return Err(Missing);
                }
                supervisor.cutoff(op)
            },
            |call| {
                Live::begin(Role::Candidate, boot, view, backing.image, call, |scope| {
                    last = Some(scope);
                    Stage::Witness.check(observe(scope))
                })
            },
        )?;
        let outcome = drive(&resolver, trial, "/work/arxcovo")?;
        drop(resolver);
        Stage::Finish.enter();
        supervisor.finish(last.ok_or(Missing)?)?;
        Ok(outcome)
    }

    pub fn service(self, boot: Boot, supervisor: &mut impl Supervisor) -> Checked<()> {
        Stage::ServiceStart.enter();
        if !cfg!(all(target_env = "gnu", not(target_feature = "crt-static"))) {
            return Err(Stop::Enrollment);
        }
        let Self {
            pins,
            backing,
            manager,
            evidence,
            mut observe,
        } = self;
        let view = pins.view;
        backing.validate(&pins)?;
        supervisor.start(Role::Service, boot, view, backing)?;
        let mut server = Resolver::fresh_boot(
            Role::Service,
            pins,
            backing,
            Stage::Listen.check(NativeKernel::service())?,
            manager,
            evidence,
            Monotonic,
        )?;
        // Retain the listener, original connections and replay ledger until
        // the independent supervisor has seen client completion.
        serve_boot(
            boot,
            supervisor,
            view,
            backing.image,
            &mut observe,
            |horizon, qualify| server.serve(horizon, qualify),
        )
    }
}

type Qualify<'a, W> = dyn FnMut(Call<'_>) -> Observation<Live<W>> + 'a;

pub(super) fn serve_boot<W: Witness>(
    boot: Boot,
    supervisor: &mut impl Supervisor,
    view: View<'_>,
    image: Digest,
    mut observe: impl FnMut(Scope) -> Observation<W>,
    mut serve: impl FnMut(Ns, &mut Qualify<'_, W>) -> Checked<()>,
) -> Checked<()> {
    let mut last = None;
    for &op in boot.operations() {
        Stage::ServiceAccept.enter();
        let horizon = supervisor.cutoff(op)?;
        let mut served = None;
        serve(horizon, &mut |call| {
            Stage::operation(op);
            if served.is_some() || call.operation != op || call.deadline_ns > horizon {
                return Err(Missing);
            }
            Live::begin(Role::Service, boot, view, image, call, |scope| {
                served = Some(scope);
                Stage::Witness.check(observe(scope))
            })
        })?;
        last = Some(served.ok_or(Missing)?);
    }
    Stage::Finish.enter();
    supervisor.finish(last.ok_or(Missing)?)?;
    Ok(())
}
