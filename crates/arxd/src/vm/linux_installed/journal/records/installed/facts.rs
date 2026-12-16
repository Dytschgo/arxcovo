//! The only message on facts.sock. Record encoding uses the same Wire implementations.
#![forbid(unsafe_code)]
use super::super::codec::{Body, Wire, read};
use super::*;
use crate::vm::linux_test_admission::owner_custody::ScopeIdentity;
use std::time::Instant;

pub(super) struct Facts {
    pub(super) stage: [u8; 32],
    pub(super) scope: ScopeIdentity,
    pub(super) writer: StorageWriterGrant,
    pub(super) query: ReplayQuery,
    pub(super) boot: BootEpoch,
    pub(super) hierarchy: Hierarchy,
    pub(super) peak: Peak,
    pub(super) validity: Validity,
    pub(super) endpoints: EndpointBinding,
    pub(super) source: Id,
    pub(super) seed: [u8; 32],
}

impl Facts {
    fn put(&self, body: &mut Body, capture: Option<Instant>) -> Result<()> {
        self.stage.put(body)?;
        self.scope.put(body)?;
        self.writer.put(body)?;
        self.query.put(body)?;
        self.boot.put(body)?;
        if let Some(time) = capture {
            time.put(body)?;
        }
        self.hierarchy.put(body)?;
        self.peak.put(body)?;
        self.validity.put(body)?;
        self.endpoints.put(body)?;
        self.source.put(body)?;
        self.seed.put(body)
    }

    pub(super) fn packet(&self, invocation: Id) -> Result<Vec<u8>> {
        let mut body = Body::tagged(1);
        invocation.put(&mut body)?;
        self.scope.boot.put(&mut body)?;
        self.put(&mut body, None)?;
        let data = body.finish();
        require(data.len() <= 4096)?;
        Ok(data)
    }

    pub(super) fn decode(
        mut data: &[u8],
        invocation: Id,
        boot: Id,
        stage: [u8; 32],
    ) -> Result<Self> {
        require(
            data.len() <= 4096
                && read::<u8>(&mut data)? == 1
                && read::<Id>(&mut data)? == invocation
                && read::<Id>(&mut data)? == boot,
        )?;
        let facts = Self {
            stage: read(&mut data)?,
            scope: read(&mut data)?,
            writer: read(&mut data)?,
            query: read(&mut data)?,
            boot: read(&mut data)?,
            hierarchy: read(&mut data)?,
            peak: read(&mut data)?,
            validity: read(&mut data)?,
            endpoints: read(&mut data)?,
            source: read(&mut data)?,
            seed: read(&mut data)?,
        };
        facts.query.validate()?;
        require(
            data.is_empty()
                && facts.stage == stage
                && facts.scope.service.id == invocation
                && facts.scope.boot == boot
                && facts.hierarchy.boot == boot
                && facts.scope.cgroup_namespace == facts.hierarchy.namespace
                && facts.query.owner == facts.scope.owner
                && facts.query.boot.boot_id == facts.boot.request.boot
                && facts.query.subject.operation == facts.boot.request.operation
                && facts.source != [0; 16]
                && facts.seed != [0; 32],
        )?;
        Ok(facts)
    }

    pub(super) fn record(
        &self,
        host: &HostSample,
        storage: StorageSample,
        idle: Idle,
        receipt: NetworkReceipt,
    ) -> Result<Vec<u8>> {
        let sampled = idle.source_capture.monotonic;
        require(sampled >= receipt.issued.monotonic && sampled >= self.validity.issued.monotonic)?;
        let mut body = Body::tagged(1);
        self.put(&mut body, Some(sampled))?;
        host.put(&mut body)?;
        storage.put(&mut body)?;
        Some(idle).put(&mut body)?;
        Some(receipt).put(&mut body)?;
        let bytes = body.finish();
        require(bytes.len() <= 4096)?;
        Ok(bytes)
    }
}
