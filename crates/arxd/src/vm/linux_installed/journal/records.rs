//! ADR 0100 Step 3d. Both nested verbs run under the service's generation
//! authorization. The original service request, never an actor-supplied lookup,
//! selects the boot (or the exact offline generation).
#![forbid(unsafe_code)]

mod codec;
mod installed;
mod media;
mod proxy;
pub(crate) use installed::{Export, GuestInputs, GuestProfile, run_publisher};
mod values;

use super::{GuestJournalServer, LiveAuthorization, Served};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::protocol::{Frame, MAX_BODY, Verb},
    vm::{
        linux_installed::guest::GuestCall,
        linux_test_admission::{
            Binding, BootSubject, Owner, Refusal, Result,
            native::{GuestProducers, LedgerAuthority, ReplayQuery, TransitionScope},
        },
    },
};
use codec::{BAD, Body, Wire, exact, require};
#[cfg(test)]
pub(in crate::vm) use installed::issue_probe_receipt;
pub(in crate::vm::linux_installed) use proxy::RecordsProxy;
use std::{os::fd::OwnedFd, sync::Arc, time::Instant};
use values::digest;

type Answer = (Vec<u8>, Vec<OwnedFd>);

/// The installed storage composition must supply both or remain closed. Producers
/// read protected records. Only disposal may mutate storage, under both fences.
pub(super) struct Sources {
    selected: Option<Arc<installed::Installed>>,
    records: Arc<dyn GuestProducers>,
    release: Option<Arc<dyn LiveAuthorization>>,
    disposal: Option<Arc<dyn media::DisposalCustody>>,
}

#[cfg(test)]
impl Default for Sources {
    fn default() -> Self {
        Self {
            selected: None,
            records: Arc::new(crate::vm::linux_test_admission::native::UnavailableGuestProducers),
            release: None,
            disposal: None,
        }
    }
}

/// Composed route tests: the service's own release authorization and a scripted storage
/// disposal, so a nested Dispose runs the real records path up to storage.
#[cfg(test)]
pub(crate) type ScriptedDispose =
    Box<dyn Fn(&crate::mcp::vm::linux_test_run::OfflineTestVm) -> bool + Send + Sync>;

#[cfg(test)]
impl Sources {
    pub(super) fn composed(release: Arc<dyn LiveAuthorization>, dispose: ScriptedDispose) -> Self {
        Self {
            release: Some(release),
            disposal: Some(Arc::new(media::ScriptedDisposal(dispose))),
            ..Self::default()
        }
    }
}

/// Composed route tests: the actor's side of one nested Dispose request for the GuestDispose
/// call `body`, sent by the actor's own `RecordsProxy` over a real paired session to `server`.
/// `None` when the exchange itself failed; otherwise the settled answer storage gave.
#[cfg(test)]
pub(crate) fn dispose_through_records(
    server: &dyn super::JournalServer,
    scope: crate::service::linux_test_installed::protocol::Scope,
    body: &[u8],
) -> Option<bool> {
    use crate::{
        service::linux_test_installed::ActorSession,
        vm::{
            linux_installed::ActorRpc,
            linux_test_admission::{
                native::{GuestMediaSource, tests::INSTALLATION},
                owner_custody::transfer_tests::fixture,
            },
        },
    };
    let GuestCall::Dispose { offline, budget_ms } =
        serde_json::from_slice::<GuestCall>(body).ok()?
    else {
        return None;
    };
    let fx = fixture();
    let (service, channel) = ActorSession::records_fixture(INSTALLATION);
    std::thread::scope(|threads| {
        let call = threads.spawn(|| {
            service.call(
                Verb::GuestDispose,
                scope,
                body.to_vec(),
                std::time::Duration::from_millis(budget_ms),
                Some(server),
            )
        });
        let outer = channel.next_request().ok()??;
        let settled = RecordsProxy::new(channel.clone(), fx.issuer.clone())
            .dispose(&offline)
            .ok();
        channel.reply(&outer, Verb::Status, vec![]).ok()?;
        call.join().ok()?.ok()?;
        settled
    })
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Kind {
    Subject = 1,
    Query = 2,
    Binding = 3,
    Reservation = 4,
    Writer = 5,
    Host = 6,
    Idle = 7,
    Storage = 8,
    Network = 9,
    Distribution = 10,
}

impl Kind {
    fn parse(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::Subject),
            2 => Ok(Self::Query),
            3 => Ok(Self::Binding),
            4 => Ok(Self::Reservation),
            5 => Ok(Self::Writer),
            6 => Ok(Self::Host),
            7 => Ok(Self::Idle),
            8 => Ok(Self::Storage),
            9 => Ok(Self::Network),
            10 => Ok(Self::Distribution),
            _ => Err(BAD),
        }
    }
}

impl GuestJournalServer {
    pub(super) fn serve_records(
        &self,
        outer: &Frame,
        request: &Frame,
        cutoff: Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        if request.binding != outer.binding
            || request.scope != outer.scope
            || request.scope.writer_generation != 1
            || request.scope.expected_revision != 1
            || request.deadline_mono_ms > outer.deadline_mono_ms
            || request.body.len() > MAX_BODY
            || Instant::now() >= cutoff
        {
            return;
        }
        let Ok(target) = serde_json::from_slice::<GuestCall>(&outer.body) else {
            return;
        };
        if target.verb() != outer.verb {
            return;
        }
        // Never queue an effect to run after authorization. Keep both guards
        // through disposal and the bounded SCM_RIGHTS write. Absence of a
        // release adapter refuses all media, including the writable pair.
        let grant = match &target {
            GuestCall::Start { boot, grant, .. } => Some((boot.boot_id, 2, grant.as_slice())),
            GuestCall::Stop { boot, grant, .. } => Some((boot.boot_id, 3, grant.as_slice())),
            _ => None,
        };
        let mut once = Some(&target);
        let mut apply = || {
            if let Some(target) = once.take()
                && let Ok((body, fds)) =
                    self.records(target, request, Served::of(&outer.scope, cutoff))
                && Instant::now() < cutoff
            {
                deliver(body, fds);
            }
        };
        self.ledger.live.authorize(cutoff, &mut || {
            if let Some(release) = &self.ledger.sources.release {
                release.authorize_guest(cutoff, grant, &mut apply);
            }
        });
    }

    fn records(&self, target: &GuestCall, request: &Frame, served: Served) -> Result<Answer> {
        served.check()?;
        let (&tag, args) = request.body.split_first().ok_or(BAD)?;
        let auth = self.ledger.auth()?;
        self.ledger.journal.records(&auth, None)?;
        let sources = &self.ledger.sources;
        let handler = Server {
            sources,
            served,
            auth,
            ledger: &self.ledger,
        };
        let boot = match target {
            GuestCall::Dispose { offline, .. } => {
                require(
                    request.verb == Verb::Media
                        && served.vm == offline.vm().vm_id
                        && served.boot == offline.vm().claim,
                )?;
                return handler.dispose(tag, args, offline);
            }
            GuestCall::Start { boot, .. }
            | GuestCall::Ready { boot, .. }
            | GuestCall::Stop { boot, .. }
            | GuestCall::Release { boot, .. } => boot,
        };
        require(served.names(boot))?;
        match request.verb {
            Verb::Produce => {
                handler.produce(Kind::parse(tag)?, args, boot, request.binding.installation)
            }
            Verb::Media if matches!(target, GuestCall::Start { .. }) => {
                let role = media::Role::parse(tag)?;
                let expected = exact(args)?;
                let (q, _) = handler.query(boot, request.binding.installation)?;
                handler.bound(&q, Some(expected), |binding| handler.media(role, binding))
            }
            _ => Err(BAD),
        }
    }
}

struct Server<'a> {
    sources: &'a Sources,
    served: Served,
    auth: LedgerAuthority,
    ledger: &'a super::ServiceLedger,
}

impl Server<'_> {
    fn query(
        &self,
        boot: &BootIdentity,
        installation: [u8; 16],
    ) -> Result<(ReplayQuery, crate::vm::VmPolicy)> {
        let records = &self.sources.records;
        let (owner, subject, policy) = records.subject(boot)?;
        let q = records.query(owner, &subject)?;
        q.validate()?;
        require(
            q.owner == owner
                && owner == self.auth.scope.identity().owner
                && q.subject == subject
                && q.boot == *boot
                && q.installation == installation,
        )?;
        // A pre-reserve query may be absent. A conflicting or internally
        // inconsistent attempt must never supply even the lookup keys.
        self.ledger.journal.records(&self.auth, Some(&q))?;
        Ok((q, policy))
    }

    // A pre-reserve call has no attempt yet. Once it exists, require the current
    // service row, writer and leaf, and reject a change during evidence collection.
    fn bound(
        &self,
        q: &ReplayQuery,
        expected: Option<[u8; 32]>,
        apply: impl FnOnce(&Binding) -> Result<Answer>,
    ) -> Result<Answer> {
        let before = self.ledger.journal.records(&self.auth, Some(q))?;
        if let Some(selected) = &self.sources.selected {
            selected.handoff(q, self.served.cutoff)?;
        }
        let b = self.sources.records.binding(q)?;
        let id = self.auth.scope.identity();
        require(
            b.owner_scope == self.auth.scope
                && b.owner == q.owner
                && b.subject == q.subject
                && b.issuer_epoch == id.issuer_epoch
                && b.claim.writer_epoch == id.writer_epoch
                && b.hierarchy.boot == id.boot
                && b.hierarchy.namespace == id.cgroup_namespace,
        )?;
        if let Some(expected) = expected {
            require(digest(&b)? == expected)?;
        }
        if let Some(row) = &before {
            let leaf = b.hierarchy.scopes().last().ok_or(BAD)?.directory;
            require(
                row.scope == TransitionScope::from_scope(&id)
                    && row.storage_writer_epoch == self.auth.storage_writer.epoch
                    && row.host_actor_leaf == (id.boot, id.actor.id, leaf.volume, leaf.file),
            )?;
        }
        self.served.check()?;
        let answer = apply(&b)?;
        require(self.ledger.auth()? == self.auth)?;
        require(before == self.ledger.journal.records(&self.auth, Some(q))?)?;
        Ok(answer)
    }

    fn produce(
        &self,
        kind: Kind,
        args: &[u8],
        boot: &BootIdentity,
        installation: [u8; 16],
    ) -> Result<Answer> {
        let mut out = Body::tagged(kind as u8);
        let records = &self.sources.records;
        if matches!(kind, Kind::Writer) {
            require(args.is_empty())?;
            self.auth.storage_writer.put(&mut out)?;
            return Ok((out.finish(), vec![]));
        }
        let (q, policy) = self.query(boot, installation)?;
        match kind {
            Kind::Subject => {
                require(exact::<BootIdentity>(args)? == *boot)?;
                (q.owner, q.subject).put(&mut out)?;
                policy.put(&mut out)?;
            }
            Kind::Query => {
                require(exact::<(Owner, BootSubject)>(args)? == (q.owner, q.subject))?;
                q.put(&mut out)?;
            }
            Kind::Binding => {
                require(args == values::query_key(&q)?)?;
                return self.bound(&q, None, |b| {
                    values::binding_reply(b, &mut out)?;
                    Ok((out.finish(), vec![]))
                });
            }
            _ => {
                let (subject, expected) = exact::<(BootSubject, [u8; 32])>(args)?;
                require(subject == q.subject)?;
                return self.bound(&q, Some(expected), |b| {
                    match kind {
                        Kind::Reservation => {
                            let req = records.reservation(b)?;
                            require(req.query == q)?;
                            req.put(&mut out)?;
                        }
                        Kind::Host => records.host(b)?.put(&mut out)?,
                        Kind::Idle => records.idle(b)?.put(&mut out)?,
                        Kind::Storage => records.storage(b)?.put(&mut out)?,
                        Kind::Network => records.network(b)?.put(&mut out)?,
                        Kind::Distribution => records
                            .distribution(b)?
                            .pin()
                            .distribution
                            .to_owned()
                            .put(&mut out)?,
                        _ => return Err(BAD),
                    }
                    Ok((out.finish(), vec![]))
                });
            }
        }
        Ok((out.finish(), vec![]))
    }
}

#[cfg(test)]
mod tests;
