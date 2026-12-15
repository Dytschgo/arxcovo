//! The actor requests only service records. Clock, cgroups, child and watchdog
//! have no wire representation.
#![forbid(unsafe_code)]

use super::{
    Binding, BootIdentity, BootSubject, Kind, Owner, Refusal, ReplayQuery, Result, Verb,
    codec::{Body, Wire, exact, require},
    digest, values,
};
use crate::vm::{
    VmPolicy,
    linux_installed::{ActorChannel, ServiceProfile},
    linux_test_admission::{
        HostSample, Idle, StorageSample,
        native::{ReserveAttempt, StorageWriterGrant},
        network::NetworkReceipt,
        owner_custody::InstalledIssuer,
    },
    qemu_distribution::EnrolledLinuxDistribution,
};
use std::sync::Arc;

pub(in crate::vm::linux_installed) struct RecordsProxy {
    pub(super) channel: ActorChannel,
    issuer: Arc<InstalledIssuer>,
}

impl RecordsProxy {
    pub(in crate::vm::linux_installed) fn new(
        channel: ActorChannel,
        issuer: Arc<InstalledIssuer>,
    ) -> Self {
        Self { channel, issuer }
    }

    fn produce(&self, kind: Kind, args: &impl Wire) -> Result<Vec<u8>> {
        let mut out = Body::tagged(kind as u8);
        args.put(&mut out)?;
        self.exchange(kind, out)
    }

    fn exchange(&self, kind: Kind, out: Body) -> Result<Vec<u8>> {
        let (reply, _) = self
            .channel
            .nested(
                (Verb::Produce, Verb::ProduceReply),
                None,
                out.finish(),
                &[],
                0,
            )
            .map_err(|_| Refusal::GateClosed)?;
        require(reply.first() == Some(&(kind as u8)))?;
        Ok(reply)
    }

    fn bound<T: Wire>(&self, kind: Kind, b: &Binding) -> Result<T> {
        exact(&self.produce(kind, &(b.subject, digest(b)?))?[1..])
    }

    pub(in crate::vm::linux_installed) fn subject(
        &self,
        boot: &BootIdentity,
    ) -> Result<(Owner, BootSubject, VmPolicy)> {
        let ((owner, subject), policy): ((Owner, BootSubject), VmPolicy) =
            exact(&self.produce(Kind::Subject, boot)?[1..])?;
        require(subject.vm == boot.vm.vm_id && subject.generation == boot.vm.generation)?;
        Ok((owner, subject, policy))
    }

    pub(in crate::vm::linux_installed) fn query(
        &self,
        owner: Owner,
        subject: &BootSubject,
    ) -> Result<ReplayQuery> {
        let q: ReplayQuery = exact(&self.produce(Kind::Query, &(owner, *subject))?[1..])?;
        q.validate()?;
        require(q.owner == owner && q.subject == *subject)?;
        Ok(q)
    }

    pub(in crate::vm::linux_installed) fn binding(&self, q: &ReplayQuery) -> Result<Binding> {
        let mut out = Body::tagged(Kind::Binding as u8);
        out.bytes(&values::query_key(q)?)?;
        let reply = self.exchange(Kind::Binding, out)?;
        let b = values::binding(&reply[1..], &self.issuer.scope()?)?;
        require(b.owner == q.owner && b.subject == q.subject)?;
        Ok(b)
    }

    pub(in crate::vm::linux_installed) fn reservation(
        &self,
        b: &Binding,
    ) -> Result<ReserveAttempt> {
        let r: ReserveAttempt = self.bound(Kind::Reservation, b)?;
        r.query.validate()?;
        require(r.query.owner == b.owner && r.query.subject == b.subject)?;
        Ok(r)
    }

    pub(in crate::vm::linux_installed) fn writer(&self) -> Result<StorageWriterGrant> {
        exact(&self.produce(Kind::Writer, &[0u8; 0])?[1..])
    }
    pub(in crate::vm::linux_installed) fn host(&self, b: &Binding) -> Result<HostSample> {
        self.bound(Kind::Host, b)
    }
    pub(in crate::vm::linux_installed) fn idle(&self, b: &Binding) -> Result<Idle> {
        self.bound(Kind::Idle, b)
    }
    pub(in crate::vm::linux_installed) fn storage(&self, b: &Binding) -> Result<StorageSample> {
        self.bound(Kind::Storage, b)
    }
    pub(in crate::vm::linux_installed) fn network(&self, b: &Binding) -> Result<NetworkReceipt> {
        self.bound(Kind::Network, b)
    }
    pub(in crate::vm::linux_installed) fn distribution(
        &self,
        b: &Binding,
    ) -> Result<EnrolledLinuxDistribution> {
        let name: String = self.bound(Kind::Distribution, b)?;
        EnrolledLinuxDistribution::from_service_profile(&ServiceProfile(name))
            .ok_or(Refusal::Binding)
    }
}
