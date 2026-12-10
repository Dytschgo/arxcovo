use anyhow::Result;

#[cfg(all(windows, target_arch = "x86_64"))]
use std::path::Path;

#[cfg(test)]
use super::hold;
#[cfg(all(windows, target_arch = "x86_64"))]
use super::native_dns;
use super::{
    Cleanup, Dns, Drained, GuestRoutes, Live, Origin, Permit, Prepared, Publication, Retirement,
    Start, Ticket, Turn, Unconfirmed, Unsettled, host_route,
};
use crate::{
    service::Shutdown,
    store::vm::publish::{HostIntent, HostState, Intent, Phase, Update},
    vm::{
        Clock, FailureReason as Failure, Id, OperationRef, VmController,
        publish::cloudflare::{
            DnsApi, DnsError, Reconciled, RecordId, Removal, Route, Sent, Submission,
        },
    },
};

/// What a publish worker knows about its own in-flight DNS POST.
enum Evidence {
    Unknown,
    /// A validated, owned create response for `position` whose ID may not
    /// be durable yet.
    Acknowledged {
        position: u8,
        id: RecordId,
    },
    /// The worker exited before submitting the POST it had marked for
    /// `position`.
    NotSubmitted {
        position: u8,
    },
}

/// A token cancelled by either input, for one bounded await.
struct Linked(Shutdown, tokio::task::AbortHandle);

impl Linked {
    fn new(first: &Shutdown, second: &Shutdown, retired: &Retirement) -> Self {
        let token = Shutdown::default();
        if first.is_cancelled() || second.is_cancelled() || retired.is_retired() {
            token.cancel();
        }
        let (first, second, linked) = (first.clone(), second.clone(), token.clone());
        let retired = retired.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                () = first.cancelled() => {}
                () = second.cancelled() => {}
                () = retired.cancelled() => {}
            }
            linked.cancel();
        });
        Self(token, task.abort_handle())
    }
}

impl Drop for Linked {
    fn drop(&mut self) {
        self.1.abort();
    }
}

impl Publication {
    async fn ready(&self, intent: &Intent, shutdown: &Shutdown) -> Result<(), Failure> {
        if self.owner_cancelled(&intent.nonce) {
            return Err(Failure::Cancelled);
        }
        let local = self.local.lock().await;
        let live = local
            .as_ref()
            .filter(|live| {
                live.vm == intent.vm
                    && live.origin.generation == intent.generation
                    && live.origin.boot == intent.boot
                    && live.origin.current()
                    && !shutdown.is_cancelled()
            })
            .ok_or(Failure::OriginUnavailable)?;
        tokio::select! {
            biased;
            () = live.origin.retired.cancelled() => Err(Failure::OriginUnavailable),
            () = shutdown.cancelled() => Err(Failure::Cancelled),
            result = live.connector.ready(intent.phase != Phase::Published) => result,
        }
    }

    #[allow(clippy::too_many_arguments)] // Explicit admission evidence and both cancellations.
    pub(crate) async fn publish<C: Clock>(
        &self,
        controller: &VmController<C>,
        operation: OperationRef,
        intent: Intent,
        prepared: Prepared,
        origin: Origin,
        ticket: &Ticket,
        shutdown: &Shutdown,
    ) -> Result<()> {
        let (generation, revoked) = (ticket.generation, &ticket.revoked);
        let result = self
            .activate(controller, &intent, prepared, &origin, ticket, shutdown)
            .await;
        // An unremoved ingress residue is never confirmed cleanup, even
        // though no process or DNS effect remains. The receipt is recorded
        // as unconfirmed before any later step can fail, so whichever path
        // settles it (this worker, the reaper or the final drain as an
        // orphan) records it as unconfirmed. It is dropped only once this
        // worker's own terminal write is durable.
        let residue = self.activations().residue == Some(generation);
        let receipt = operation.receipt.activity_id;
        if residue {
            self.activations().unconfirmed_receipts.insert(receipt);
        }
        let authorized = || origin.current() && !shutdown.is_cancelled() && !revoked.is_cancelled();
        let commit_authorized = || {
            let authorized = authorized();
            #[cfg(test)]
            if let Some((entered, release)) = self.commit_hook.lock().unwrap().take() {
                let _ = entered.send(());
                let _ = release.recv();
            }
            authorized
        };
        let live = self
            .local
            .lock()
            .await
            .as_ref()
            .is_some_and(|live| live.generation == generation);
        if result.is_ok() && live && authorized() {
            #[cfg(test)]
            let _ = hold(&self.commit_gate).await;
            // The final authorization runs inside the commit transaction,
            // and the durable transition requires a still-`publishing`
            // intent. An owner revocation, an origin retirement or a
            // committed `revoking` before it always wins. The local slot is
            // not held here, so a revocation stop never waits on SQLite.
            match controller.commit_publication(operation, &intent.nonce, commit_authorized) {
                Ok(true) if authorized() => return Ok(()),
                Ok(true) => {
                    // A revocation, origin retirement or shutdown landed
                    // inside the transaction, after its authorization and
                    // before COMMIT. The receipt stands, and this worker
                    // drives the activation back to unpublished itself.
                    let reason = if origin.current() {
                        Failure::Cancelled
                    } else {
                        Failure::OriginUnavailable
                    };
                    self.record_worker_failure(&intent.nonce, reason);
                    let bound = shutdown.is_cancelled().then_some(shutdown);
                    self.cleanup(
                        controller,
                        intent.vm,
                        Some(reason),
                        Evidence::Unknown,
                        bound,
                        Some(&origin),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(false) => {}
                Err(error) => {
                    self.stop_activation(generation).await;
                    return Err(error);
                }
            }
        }

        let (failure, evidence) = match result {
            Err((failure, evidence)) => (failure, evidence),
            Ok(()) if !origin.current() => (Failure::OriginUnavailable, Evidence::Unknown),
            Ok(()) => (Failure::Cancelled, Evidence::Unknown),
        };
        self.record_worker_failure(&intent.nonce, failure);
        let cleanup = self
            .cleanup(
                controller,
                intent.vm,
                Some(failure),
                evidence,
                Some(shutdown),
                Some(&origin),
            )
            .await?;
        let clean = cleanup == Cleanup::Released && !residue;
        // A latched owner cause wins over this worker's local failure.
        let failure = self.cause(&intent.nonce, Some(failure));
        controller.finish_publication(operation, None, failure, Some(clean))?;
        self.activations().unconfirmed_receipts.remove(&receipt);
        Ok(())
    }

    fn map_dns_error(error: DnsError) -> (Failure, Evidence) {
        match error {
            DnsError::Conflict => (Failure::DnsConflict, Evidence::Unknown),
            _ => (Failure::DnsUnavailable, Evidence::Unknown),
        }
    }

    async fn connect_local<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        origin: &Origin,
        ticket: &Ticket,
        shutdown: &Shutdown,
        local_setup: (Option<GuestRoutes>, Start),
    ) -> Result<(), (Failure, Evidence)> {
        let (routes, start) = local_setup;
        let (generation, revoked) = (ticket.generation, &ticket.revoked);
        let mut local = self.local.lock().await;
        if local.is_some() {
            return Err((Failure::CleanupUnconfirmed, Evidence::Unknown));
        }
        let stop = Linked::new(revoked, shutdown, &origin.retired);
        if let Some(routes) = routes {
            let readiness = origin.name().map_err(|e| (e, Evidence::Unknown))?;
            let install = routes.session.install_routes(
                controller.compose_store(),
                intent,
                readiness,
                routes.zone,
                &stop.0,
            );
            tokio::select! {
                biased;
                () = origin.retired.cancelled() => return Err((Failure::OriginUnavailable, Evidence::Unknown)),
                () = stop.0.cancelled() => return Err((Failure::Cancelled, Evidence::Unknown)),
                result = install => result.map_err(|_| (Failure::OriginUnavailable, Evidence::Unknown))?,
            }
        }
        let mut unsettled = Unsettled::default();
        let started = start.connect(intent, origin, &stop.0, &mut unsettled).await;
        match unsettled {
            Unsettled::Nothing => {}
            Unsettled::Process(connector) => {
                *local = Some(Live {
                    vm: intent.vm,
                    generation,
                    origin: origin.clone(),
                    connector,
                });
            }
            // Recorded for this publication's receipt and for the
            // final drain, which cannot claim a clean settlement.
            Unsettled::Residue => self.activations().residue = Some(generation),
        }
        let connector = started.map_err(|failure| (failure, Evidence::Unknown))?;
        *local = Some(Live {
            vm: intent.vm,
            generation,
            origin: origin.clone(),
            connector,
        });
        Ok(())
    }

    async fn submit_host_record<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        dns: &Dns,
        fences: (&Origin, &Ticket, &Shutdown),
        target: (&HostIntent, &Route),
    ) -> Result<RecordId, (Failure, Evidence)> {
        let (origin, ticket, shutdown) = fences;
        let (host, route) = target;
        let (generation, revoked) = (ticket.generation, &ticket.revoked);
        let cause = || {
            if origin.retired.is_retired() {
                Some(Failure::OriginUnavailable)
            } else if revoked.is_cancelled() || shutdown.is_cancelled() {
                Some(Failure::Cancelled)
            } else {
                None
            }
        };
        let permit = Permit {
            publication: self,
            generation,
            origin,
            shutdown,
            possibly: std::sync::atomic::AtomicBool::default(),
        };
        let submission = Submission::with(&permit);
        let id = tokio::select! {
            biased;
            () = origin.retired.cancelled() => Err(None),
            () = shutdown.cancelled() => Err(None),
            // Owner revocation abandons the POST only while it is unsent.
            () = async {
                revoked.cancelled().await;
                if submission.sent() == Sent::Possibly {
                    std::future::pending::<()>().await;
                }
            } => Err(None),
            result = dns.create(route, &submission) => result.map_err(Some),
        };
        match id {
            Ok(id) => Ok(id),
            Err(error) if submission.sent() == Sent::Possibly => Err(match error {
                Some(error) => Self::map_dns_error(error),
                None => (cause().unwrap_or(Failure::Cancelled), Evidence::Unknown),
            }),
            Err(error) => {
                let cause = cause()
                    .or(error.map(|error| Self::map_dns_error(error).0))
                    .unwrap_or(Failure::Cancelled);
                self.mark_unsubmitted(&intent.nonce, &host.marker);
                let _withdrawn = controller
                    .update_publication(
                        &intent.nonce,
                        Update::HostPostWithdrawn {
                            position: host.position,
                        },
                    )
                    .is_ok();
                Err((
                    cause,
                    Evidence::NotSubmitted {
                        position: host.position,
                    },
                ))
            }
        }
    }

    async fn activate_host<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        dns: &Dns,
        fences: (&Origin, &Ticket, &Shutdown),
        target: (&HostIntent, &Route),
    ) -> Result<(), (Failure, Evidence)> {
        let (origin, ticket, shutdown) = fences;
        let (host, route) = target;
        controller
            .update_publication(
                &intent.nonce,
                Update::HostPostPossible {
                    position: host.position,
                },
            )
            .map_err(|_| (Failure::CleanupUnconfirmed, Evidence::Unknown))?;
        #[cfg(test)]
        let _ = hold(&self.marker_gate).await;
        if !origin.current() || shutdown.is_cancelled() || ticket.revoked.is_cancelled() {
            self.mark_unsubmitted(&intent.nonce, &host.marker);
            let failure = if origin.current() {
                Failure::Cancelled
            } else {
                Failure::OriginUnavailable
            };
            let _withdrawn = controller
                .update_publication(
                    &intent.nonce,
                    Update::HostPostWithdrawn {
                        position: host.position,
                    },
                )
                .is_ok();
            return Err((
                failure,
                Evidence::NotSubmitted {
                    position: host.position,
                },
            ));
        }
        #[cfg(test)]
        let _ = hold(&self.submit_gate).await;
        let id = self
            .submit_host_record(controller, intent, dns, fences, target)
            .await?;
        // The acknowledged ID is durable before verification, so a
        // failed exact lookup can never discard it.
        if controller
            .update_publication(
                &intent.nonce,
                Update::HostRecord {
                    position: host.position,
                    record: id.as_str(),
                },
            )
            .is_err()
        {
            return Err((
                Failure::CleanupUnconfirmed,
                Evidence::Acknowledged {
                    position: host.position,
                    id,
                },
            ));
        }
        tokio::select! {
            biased;
            () = origin.retired.cancelled() => return Err((Failure::OriginUnavailable, Evidence::Unknown)),
            () = shutdown.cancelled() => return Err((Failure::Cancelled, Evidence::Unknown)),
            result = dns.verify(route, &id) => result.map_err(Self::map_dns_error)?,
        }
        controller
            .update_publication(
                &intent.nonce,
                Update::HostVerified {
                    position: host.position,
                },
            )
            .map_err(|_| (Failure::CleanupUnconfirmed, Evidence::Unknown))
    }

    /// Errors carry this worker's POST evidence: an acknowledged record ID
    /// that could not be made durable, or proof that it never submitted.
    #[allow(clippy::too_many_arguments)] // The activation identity and both cancellations.
    async fn activate<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        prepared: Prepared,
        origin: &Origin,
        ticket: &Ticket,
        shutdown: &Shutdown,
    ) -> Result<(), (Failure, Evidence)> {
        let Prepared {
            dns,
            routes: guest_routes,
            start,
        } = prepared;
        #[cfg(test)]
        let _ = hold(&self.activate_gate).await;
        if intent.hosts.is_empty() {
            return Err((Failure::OriginUnavailable, Evidence::Unknown));
        }
        let routes: Vec<(&HostIntent, Route)> = intent
            .hosts
            .iter()
            .map(|host| Ok((host, host_route(intent, host)?)))
            .collect::<Result<_, Failure>>()
            .map_err(|failure| (failure, Evidence::Unknown))?;
        if !origin.current() || shutdown.is_cancelled() {
            return Err((Failure::OriginUnavailable, Evidence::Unknown));
        }
        // Preflight every hostname in stable position order before any
        // connector start or DNS mutation.
        for (_, route) in &routes {
            tokio::select! {
                biased;
                () = ticket.revoked.cancelled() => return Err((Failure::Cancelled, Evidence::Unknown)),
                () = origin.retired.cancelled() => return Err((Failure::OriginUnavailable, Evidence::Unknown)),
                () = shutdown.cancelled() => return Err((Failure::Cancelled, Evidence::Unknown)),
                result = dns.preflight(route) => result.map_err(Self::map_dns_error)?,
            }
        }
        self.connect_local(
            controller,
            intent,
            origin,
            ticket,
            shutdown,
            (guest_routes, start),
        )
        .await?;
        self.ready(intent, shutdown)
            .await
            .map_err(|failure| (failure, Evidence::Unknown))?;
        // Create and verify every hostname in stable position order with
        // independent per-row ownership markers, custody and cancellation
        // evidence.
        for &(host, ref route) in &routes {
            self.activate_host(
                controller,
                intent,
                &dns,
                (origin, ticket, shutdown),
                (host, route),
            )
            .await?;
        }
        self.ready(intent, shutdown)
            .await
            .map_err(|failure| (failure, Evidence::Unknown))
    }

    /// Waits for the effects slot. Its pending receipt keeps publish
    /// admission for `vm` closed, so no later activation can start before
    /// this worker settles.
    pub(crate) async fn unpublish<C: Clock>(
        &self,
        controller: &VmController<C>,
        operation: OperationRef,
        vm: Id,
        origin: Option<&Origin>,
        shutdown: &Shutdown,
    ) -> Result<()> {
        #[cfg(test)]
        let _ = hold(&self.unpublish_gate).await;
        let _slot = self.slot().await;
        let released = self
            .cleanup(
                controller,
                vm,
                None,
                Evidence::Unknown,
                Some(shutdown),
                origin,
            )
            .await?
            == Cleanup::Released;
        controller.finish_publication(
            operation,
            None,
            (!released).then_some(Failure::CleanupUnconfirmed),
            Some(released),
        )
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) async fn retire_boot<C: Clock>(
        &self,
        controller: &VmController<C>,
        vm: Id,
    ) -> Result<bool> {
        let _slot = self.slot().await;
        Ok(self
            .cleanup(controller, vm, None, Evidence::Unknown, None, None)
            .await?
            == Cleanup::Released)
    }

    /// One reaper turn. Skips as busy while another effect holds the slot.
    pub(crate) async fn turn<C: Clock>(
        &self,
        controller: &VmController<C>,
        shutdown: &Shutdown,
    ) -> Result<Turn> {
        let Some(_slot) = self.claim() else {
            return Ok(Turn::Busy);
        };
        self.reconcile(controller, shutdown).await
    }

    /// The final drain's reconciliation, after every worker and stop
    /// joined and local ingress is confirmed down. It waits for the
    /// exclusive effects slot within `deadline`. Clean requires no intent,
    /// no pending publication receipt, no lost completion and no residue;
    /// a timeout or failure is unconfirmed and leaves the durable intent,
    /// cause and evidence in place. Settled entries are cleared, and owner
    /// causes and no-submission proof only on a clean settlement.
    pub(crate) async fn finish<C: Clock>(
        &self,
        controller: &VmController<C>,
        shutdown: &Shutdown,
        deadline: tokio::time::Instant,
    ) -> Drained {
        let turn = tokio::time::timeout_at(deadline, async {
            let _slot = self.slot().await;
            self.reconcile(controller, shutdown).await
        })
        .await;
        let outcome = match turn {
            Ok(Ok(Turn::Idle)) => match controller.publication_receipts_pending() {
                Ok(0) => None,
                _ => Some(Unconfirmed::Publication),
            },
            Ok(Ok(_)) => Some(Unconfirmed::Publication),
            Ok(Err(_)) | Err(_) => Some(Unconfirmed::Reconciliation),
        };
        let (lost, residue) = {
            let activations = self.activations();
            (activations.lost, activations.residue.is_some())
        };
        let outcome = if lost {
            Some(Unconfirmed::LostCompletion)
        } else if residue {
            Some(Unconfirmed::LocalResidue)
        } else {
            outcome
        };
        self.clear(outcome.is_none());
        outcome.map_or(Drained::Clean, Drained::Unconfirmed)
    }

    async fn reconcile<C: Clock>(
        &self,
        controller: &VmController<C>,
        shutdown: &Shutdown,
    ) -> Result<Turn> {
        let intent = controller.publication_intent()?;
        {
            // No-submission proof and owner causes are kept only for the
            // durable intent and live activations.
            let mut activations = self.activations();
            if let Some(intent) = &intent {
                activations
                    .unsubmitted
                    .retain(|(nonce, _)| nonce == &intent.nonce);
            } else {
                activations.unsubmitted.clear();
            }
            activations.prune_causes(intent.as_ref().map(|intent| intent.nonce.as_str()));
        }
        let turn = match intent {
            None => Turn::Idle,
            Some(intent) => {
                let stale = if intent.phase == Phase::Published {
                    self.ready(&intent, shutdown).await.err().map(Some)
                } else {
                    Some(intent.reason)
                };
                match stale {
                    None => Turn::Healthy,
                    Some(reason) => match self
                        .cleanup(controller, intent.vm, reason, Evidence::Unknown, None, None)
                        .await?
                    {
                        Cleanup::Released => Turn::Idle,
                        Cleanup::Pending(why) => Turn::Pending(why),
                    },
                }
            }
        };
        // Under the slot no worker settles concurrently. A receipt whose
        // worker exited without its terminal write is settled here once
        // its VM has no publication intent left.
        let unconfirmed = self.activations().unconfirmed_receipts.clone();
        let settled = {
            let workers = self.workers();
            controller.settle_orphaned_publications(&workers, &unconfirmed)?
        };
        let mut activations = self.activations();
        for receipt in settled {
            activations.unconfirmed_receipts.remove(&receipt);
        }
        Ok(turn)
    }

    async fn cleanup_host_row<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        host: &HostIntent,
        row_ack: Option<RecordId>,
        unsubmitted: bool,
        fences: (Option<&Origin>, Option<&Shutdown>),
    ) -> Result<(), Failure> {
        let (origin, shutdown) = fences;
        let row_result = if !host.post_possible || unsubmitted {
            Ok(())
        } else {
            tokio::select! {
                biased;
                () = async {
                    match origin {
                        Some(origin) => origin.retired.route_cancelled().await,
                        None => std::future::pending().await,
                    }
                } => Err(Failure::OriginUnavailable),
                () = async {
                    match shutdown {
                        Some(shutdown) => shutdown.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => Err(Failure::Cancelled),
                result = self.remove_host_dns(controller, intent, host, row_ack) => result,
            }
        };
        match row_result {
            Ok(()) => controller
                .update_publication(
                    &intent.nonce,
                    Update::HostCleaned {
                        position: host.position,
                    },
                )
                .map_err(|_| Failure::CleanupUnconfirmed),
            Err(err) => {
                let still_ambiguous = host.record.is_none() && err == Failure::CleanupUnconfirmed;
                let _ = controller.update_publication(
                    &intent.nonce,
                    Update::HostCleanupPending {
                        position: host.position,
                        ambiguous: still_ambiguous,
                        reason: Some(err),
                    },
                );
                Err(err)
            }
        }
    }

    async fn cleanup<C: Clock>(
        &self,
        controller: &VmController<C>,
        vm: Id,
        reason: Option<Failure>,
        evidence: Evidence,
        shutdown: Option<&Shutdown>,
        origin: Option<&Origin>,
    ) -> Result<Cleanup> {
        #[cfg(test)]
        self.cleanup_registry
            .lock()
            .unwrap()
            .push(self.registry_len());
        // Under the effects slot only this VM's current or leftover
        // connector can be live, so a VM-scoped stop is exact here.
        let local = self.stop_local(Some(vm)).await;
        if local {
            self.retire(vm);
        }
        let Some(intent) = controller
            .publication_intent()?
            .filter(|intent| intent.vm == vm)
        else {
            return Ok(if local {
                Cleanup::Released
            } else {
                Cleanup::Pending(Failure::CleanupUnconfirmed)
            });
        };
        let origin = origin
            .filter(|origin| origin.generation == intent.generation && origin.boot == intent.boot);
        // Retry with the latched cause even if its checkpoint failed.
        let reason = self.cause(&intent.nonce, reason);
        controller.update_publication(&intent.nonce, Update::Phase(Phase::Revoking, reason))?;
        // Clean EVERY child row independently without short-circuiting:
        // owned DNS records are removed even when a different row is
        // blocked or ambiguous.
        let mut first_cleanup_error: Option<Failure> = None;
        let (mut acknowledged, not_submitted_pos) = match evidence {
            Evidence::Acknowledged { position, id } => (Some((position, id)), None),
            Evidence::NotSubmitted { position } => (None, Some(position)),
            Evidence::Unknown => (None, None),
        };
        for host in &intent.hosts {
            if host.state == HostState::Cleaned {
                continue;
            }
            // A proven unsubmitted POST needs no remote work, so it is
            // decided before DNS and before cancellation can win.
            let unsubmitted = host.record.is_none()
                && (not_submitted_pos == Some(host.position)
                    || self.unsubmitted(&intent.nonce, &host.marker));
            let row_ack = acknowledged
                .as_ref()
                .is_some_and(|(pos, _)| *pos == host.position)
                .then(|| acknowledged.take().map(|(_, id)| id))
                .flatten();
            if let Err(err) = self
                .cleanup_host_row(
                    controller,
                    &intent,
                    host,
                    row_ack,
                    unsubmitted,
                    (origin, shutdown),
                )
                .await
            {
                first_cleanup_error.get_or_insert(err);
            }
        }
        let outcome = match (first_cleanup_error, local) {
            (None, true) => Cleanup::Released,
            (dns_err, _) => {
                Cleanup::Pending(reason.or(dns_err).unwrap_or(Failure::CleanupUnconfirmed))
            }
        };
        let update = match outcome {
            Cleanup::Released => Update::Released(reason),
            Cleanup::Pending(why) => Update::Phase(Phase::CleanupPending, Some(why)),
        };
        let released = outcome == Cleanup::Released;
        if shutdown.is_none() {
            controller.reconcile_publication(&intent, update, reason, released)?;
        } else {
            controller.update_publication(&intent.nonce, update)?;
        }
        if released {
            self.clear_unsubmitted(&intent.nonce);
            self.activations()
                .worker_failure
                .take_if(|(nonce, _)| nonce == &intent.nonce);
        }
        Ok(outcome)
    }

    async fn remove_host_dns<C: Clock>(
        &self,
        controller: &VmController<C>,
        intent: &Intent,
        host: &HostIntent,
        acknowledged: Option<RecordId>,
    ) -> Result<(), Failure> {
        if !host.post_possible {
            return Ok(());
        }
        let dns = self.cleanup_dns(intent).ok_or(Failure::DnsUnavailable)?;
        let route = host_route(intent, host)?;
        let unavailable = |_| Failure::DnsUnavailable;
        let id = match (&host.record, acknowledged) {
            (Some(id), _) => RecordId::parse(id.clone()).map_err(|_| Failure::DnsUnavailable)?,
            // An acknowledged ID whose custody write failed: retry custody
            // and target it either way.
            (None, Some(id)) => {
                let _ = controller.update_publication(
                    &intent.nonce,
                    Update::HostRecord {
                        position: host.position,
                        record: id.as_str(),
                    },
                );
                id
            }
            (None, None) => match dns.reconcile(&route).await.map_err(unavailable)? {
                Reconciled::Owned(id) | Reconciled::OwnedWithConflict(id) => {
                    controller
                        .update_publication(
                            &intent.nonce,
                            Update::HostRecord {
                                position: host.position,
                                record: id.as_str(),
                            },
                        )
                        .map_err(|_| Failure::CleanupUnconfirmed)?;
                    id
                }
                Reconciled::Absent => return Err(Failure::CleanupUnconfirmed),
                Reconciled::ForeignOrAmbiguous => return Err(Failure::DnsConflict),
            },
        };
        match dns.remove(&route, &id).await.map_err(unavailable)? {
            Removal::Absent => Ok(()),
            Removal::ForeignOrAmbiguous => Err(Failure::DnsConflict),
        }
    }

    #[cfg_attr(
        not(test),
        allow(
            clippy::unused_self,
            reason = "the test transport belongs to this publication"
        )
    )]
    fn cleanup_dns(&self, intent: &Intent) -> Option<Dns> {
        #[cfg(test)]
        if let Some(fake) = self.fake.lock().unwrap().as_ref() {
            fake.credential_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return fake
                .credential
                .load(std::sync::atomic::Ordering::SeqCst)
                .then(|| Dns::Fixture(fake.clone()));
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            native_dns(Path::new(&intent.credential_ref))
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = intent;
            None
        }
    }
}
