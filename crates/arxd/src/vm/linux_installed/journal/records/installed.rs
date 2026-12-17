//! Only the service's enrolled scope and VM store can select a boot. The
//! request argument is a comparison value after the current run is read.
#![forbid(unsafe_code)]

mod export;
mod facts;
mod files;
mod publisher;
pub(crate) use export::Export;
pub(crate) use publisher::run_publisher;
#[cfg(test)]
mod tests;
use super::super::WriterGrants;
use super::{
    Binding, BootIdentity, BootSubject, GuestProducers, LiveAuthorization, Owner, Refusal,
    ReplayQuery, Result, Sources,
    codec::{BAD, require},
};
use crate::{
    mcp::vm::linux_test_run::{OfflineTestVm, OwnedTestVm},
    service::linux_test_installed::clock::PairedClock,
    store::vm::{
        VmStore,
        installed_linux::{InstalledScope, OutboxState, boot_intent, load_scoped_vm},
        linux_committed::proof::CommittedClone,
        linux_test::{BootEpoch, current_boot_with_release},
        static_vm,
    },
    vm::{
        Action, ClockReading, Id, VmPolicy,
        linux_storage::{
            native::installed::{DirectoryPins, InstalledStorageCustody},
            verify_recorded_preparation,
        },
        linux_test_admission::{
            Assets, Claim, EndpointBinding, HeldImmutable, Hierarchy, HostSample, Idle,
            ImmutableAsset, Peak, RecipePin, StorageSample, Validity, VerityRole,
            native::{
                AttemptPhase, CgroupRootCandidate, ChildProbe, GuestMedia, GuestMediaSource,
                GuestWatchdog, LedgerAuthority, ReserveAttempt, StorageWriterGrant, charge,
                ledger::GuestLedger,
            },
            network::{NetworkReceipt, NetworkSubject, Plan},
            owner_custody::InstalledOwnerScope,
        },
        paths::{ArtifactPin, FileIdentity},
        qemu_distribution::EnrolledLinuxDistribution,
    },
};
#[cfg(test)]
pub(in crate::vm) use publisher::issue_probe_receipt;
use std::{ffi::CString, fs::File, path::PathBuf, sync::Arc};

pub(crate) struct GuestInputs {
    pub(crate) export: Option<Arc<Export>>,
    pub(crate) scope: InstalledScope,
    pub(crate) clock: Arc<PairedClock>,
    pub(crate) profile: GuestProfile,
    /// `[state, golden, asset anchor]` as P0 opened them; see `files`.
    pub(crate) directories: files::GuestDirectories,
}

#[cfg(test)]
pub(crate) type SeedMeasure = fn(&File) -> Option<[u8; 32]>;

/// Immutable values projected from the authenticated private stage.
pub(crate) struct GuestProfile {
    #[cfg(test)]
    pub(crate) test_measure: Option<SeedMeasure>,
    pub(crate) stage: [u8; 32],
    pub(crate) state: DirectoryPins,
    pub(crate) asset_root: DirectoryPins,
    pub(crate) assets: [(String, ArtifactPin, [u8; 32]); 3],
    pub(crate) argv: Vec<String>,
    pub(crate) golden: DirectoryPins,
    pub(crate) golden_pins: [ArtifactPin; 2],
    pub(crate) workspace: PathBuf,
    pub(crate) runtime: Option<PathBuf>,
    pub(crate) mounts: (u64, u64),
    pub(crate) distribution: EnrolledLinuxDistribution,
    pub(crate) recipe: [u8; 32],
    pub(crate) network: [u8; 32],
    pub(crate) closure: [u8; 32],
    pub(crate) workload: (u32, u64, u64),
}

#[derive(Clone)]
pub(super) struct Installed {
    installation: Id,
    scope: InstalledOwnerScope,
    store: Arc<VmStore>,
    grants: Arc<dyn WriterGrants>,
    custody: Arc<InstalledStorageCustody>,
    inputs: Arc<GuestInputs>,
    // One observation file per installed source, shared by all producer clones.
    last_capture: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

impl Sources {
    pub(in crate::vm::linux_installed::journal) fn verify_reservation(
        &self,
        r: &ReserveAttempt,
    ) -> Result<()> {
        #[cfg(test)]
        if self.release.is_none() {
            return Ok(());
        }
        let (owner, subject, _) = self.records.subject(&r.query.boot)?;
        let query = self.records.query(owner, &subject)?;
        require(query == r.query)?;
        let binding = self.records.binding(&query)?;
        require(self.records.reservation(&binding)? == *r)
    }

    pub(in crate::vm::linux_installed::journal) fn installed(
        enrolled: (Id, String),
        scope: InstalledOwnerScope,
        store: Arc<VmStore>,
        grants: Arc<dyn WriterGrants>,
        custody: Arc<InstalledStorageCustody>,
        release: Arc<dyn LiveAuthorization>,
        inputs: GuestInputs,
    ) -> anyhow::Result<Self> {
        let owner = scope.identity().owner;
        anyhow::ensure!(
            enrolled.1 == inputs.scope.principal
                && (owner.uid, owner.primary_gid) == (inputs.scope.uid, inputs.scope.gid),
            "guest enrollment differs from the accepted service peer"
        );
        let installed = Arc::new(Installed {
            installation: enrolled.0,
            scope,
            store,
            grants,
            custody: custody.clone(),
            inputs: Arc::new(inputs),
            last_capture: Arc::default(),
        });
        Ok(Self {
            selected: Some(installed.clone()),
            records: installed,
            release: Some(release),
            disposal: Some(custody),
        })
    }
}

struct Run {
    query: ReplayQuery,
    boot: BootEpoch,
    clone: CommittedClone,
    seed: FileIdentity,
    golden: (Id, FileIdentity),
    expires: i64,
}

impl Installed {
    fn now(&self) -> Result<ClockReading> {
        self.inputs
            .clock
            .sample()
            .map(|sample| sample.vm())
            .map_err(|_| Refusal::GateClosed)
    }

    fn current(&self, vm: Id) -> Result<Run> {
        let sc = &self.inputs.scope;
        let now = self.now()?.utc_ms;
        self.store
            .read_only(|db| {
                use anyhow::{Context, ensure};
                let row = load_scoped_vm(db, sc, vm)?.context("guest not enrolled")?;
                ensure!(row.expires_ms > now, "expired guest");
                let (boot, released) =
                    current_boot_with_release(db, row.claim_scope)?.context("no boot")?;
                let req = boot.request;
                ensure!(released.is_none(), "boot released");
                let (outbox, intent) =
                    boot_intent::load_start_outbox(db, sc, req.operation)?.context("no Start")?;
                let intent = intent.context("no boot intent")?;
                intent.validate_for_outbox(&outbox)?;
                ensure!(
                    intent.tentative == boot
                        && outbox.vm_id == vm
                        && outbox.generation == row.generation
                        && outbox.claim_scope == row.claim_scope
                        && outbox.live_key == req.operation
                        && outbox.activity_id == req.activity
                        && matches!(outbox.state, OutboxState::Pending | OutboxState::Dispatched),
                    "guest Start identity changed"
                );
                verify_recorded_preparation(db, row.claim_scope)?;
                let clone = CommittedClone::read(
                    db,
                    &sc.principal,
                    vm,
                    row.generation,
                    row.create_operation,
                    now,
                )?
                .context("guest clone unavailable")?;
                ensure!(
                    clone.scope == row.claim_scope
                        && clone.activity == row.create_activity_id
                        && clone.template == sc.template_id
                        && clone.golden == sc.golden_generation,
                    "guest allocation changed"
                );
                let (slots, golden) = clone.golden_pair(db)?;
                ensure!(
                    golden.map(|asset| asset.pin) == self.inputs.profile.golden_pins,
                    "golden changed"
                );
                let seed: [u8; 52] = db.query_row(
                    "SELECT seed FROM linux_test_preparation_v1 WHERE scope_id=?1 AND progress=0",
                    [clone.scope],
                    |r| r.get(0),
                )?;
                let seed = FileIdentity {
                    volume: u64::from_le_bytes(seed[..8].try_into()?),
                    file: seed[8..24].try_into()?,
                };
                let owned = OwnedTestVm {
                    owner: sc.owner_id,
                    vm_id: vm,
                    generation: row.generation,
                    claim: row.claim_scope,
                };
                let query = ReplayQuery {
                    installation: self.installation,
                    principal: sc.principal.clone(),
                    owner: self.scope.identity().owner,
                    boot: BootIdentity {
                        vm: owned,
                        boot_id: req.boot,
                    },
                    subject: BootSubject {
                        store: static_vm::host_id(db)?,
                        operation: req.operation,
                        action: Action::Start,
                        phase: req.worker,
                        vm,
                        generation: row.generation,
                        boot_nonce: req.transport,
                    },
                };
                Ok(Run {
                    query,
                    boot,
                    clone,
                    seed,
                    golden: (slots.disk.key, golden[0].identity),
                    expires: row.expires_ms,
                })
            })
            .map_err(|_| BAD)
    }

    fn checked(&self, b: &Binding) -> Result<(Run, files::Observed)> {
        let run = self.current(b.subject.vm)?;
        let observed = self.observe(&run)?;
        require(self.assemble(&run, &observed)? == *b)?;
        Ok((run, observed))
    }

    fn assemble(&self, run: &Run, facts: &files::Observed) -> Result<Binding> {
        let (p, d) = (&self.inputs.profile, &self.inputs.directories);
        let scope = self.scope.identity();
        let (_, qemu) = p.asset(d, 0)?;
        let (_, code) = p.asset(d, 1)?;
        let (_, golden) = p.golden(d, run)?;
        let seed = ImmutableAsset {
            held: run.seed,
            anchor: run.seed,
            pin: run.clone.seed,
            verity: facts.seed_verity,
        };
        let slot = p.workspace.join(format!(
            "prepare-{}",
            hex::encode(run.query.subject.generation)
        ));
        let runtime = p.runtime.as_ref().ok_or(Refusal::Network)?;
        let path = |path: PathBuf| path.into_os_string().into_string().map_err(|_| BAD);
        let assets = Assets {
            qemu,
            code,
            seed,
            golden: Some(golden),
            vars: run.clone.pair[1].identity,
            disk: run.clone.pair[0].identity,
            runtime_closure: p.closure,
        };
        let plan = Plan {
            code: path(p.asset_root.path.join(&p.assets[1].0))?,
            vars: path(slot.join("vars.fd"))?,
            disk: path(slot.join("disk.qcow2"))?,
            seed: path(slot.join("cidata.iso"))?,
            golden: Some(path(
                p.golden
                    .path
                    .join(format!("{}.disk", hex::encode(run.golden.0))),
            )?),
            qmp: path(runtime.join("qmp.sock"))?,
            guest: path(runtime.join("guest.sock"))?,
            descriptors: vec![],
        };
        plan.arguments(&facts.peak, &assets)?;
        Ok(Binding {
            owner: scope.owner,
            owner_scope: self.scope,
            subject: run.query.subject,
            recipe: RecipePin {
                digest: p.recipe,
                max_ram: p.workload.1,
            },
            assets,
            claim: Claim {
                id: run.clone.scope,
                writer_epoch: scope.writer_epoch,
                workspace_mount: u128::from(p.mounts.0).to_le_bytes(),
                outer_mount: u128::from(p.mounts.1).to_le_bytes(),
            },
            peak: facts.peak.clone(),
            hierarchy: facts.hierarchy.clone(),
            issuer_epoch: scope.issuer_epoch,
            activity_source: facts.activity_source,
            validity: facts.validity,
            network: NetworkSubject {
                host_boot: scope.boot,
                stack: p.network,
                recipe: p.recipe,
            },
            plan,
        })
    }
}

impl GuestProducers for Installed {
    fn clock(&self) -> Result<ClockReading> {
        self.now()
    }
    fn subject(&self, boot: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)> {
        let q = self.current(boot.vm.vm_id)?.query;
        require(q.boot == *boot)?;
        Ok((q.owner, q.subject, VmPolicy::default()))
    }
    fn query(&self, owner: Owner, subject: &BootSubject) -> Result<ReplayQuery> {
        let q = self.current(subject.vm)?.query;
        require(q.owner == owner && q.subject == *subject)?;
        Ok(q)
    }
    fn binding(&self, q: &ReplayQuery) -> Result<Binding> {
        let run = self.current(q.subject.vm)?;
        require(run.query == *q)?;
        self.assemble(&run, &self.observe(&run)?)
    }
    fn reservation(&self, b: &Binding) -> Result<ReserveAttempt> {
        let (run, observed) = self.checked(b)?;
        Ok(ReserveAttempt {
            query: run.query,
            prep_operation: run.clone.operation,
            run_epoch: run.boot,
            leaf: b.hierarchy.scopes().last().ok_or(BAD)?.directory,
            charge: charge(b)?,
            endpoints: observed.endpoints,
        })
    }
    fn writer(&self) -> Result<StorageWriterGrant> {
        self.grants.current()
    }
    fn host(&self, b: &Binding) -> Result<HostSample> {
        Ok(self.checked(b)?.1.host)
    }
    fn idle(&self, b: &Binding) -> Result<Idle> {
        let facts = self.checked(b)?.1;
        let idle = facts.idle.ok_or(Refusal::IdleUnverified)?;
        let now = self.now()?;
        idle.check(b, now)?;
        let bounded = idle.bounded_by(facts.sampled);
        bounded.check(b, now)?;
        Ok(bounded)
    }
    fn storage(&self, b: &Binding) -> Result<StorageSample> {
        let sample = self.checked(b)?.1.storage;
        sample.check(&b.peak)?;
        Ok(sample)
    }
    fn network(&self, b: &Binding) -> Result<NetworkReceipt> {
        let receipt = self.checked(b)?.1.network.ok_or(Refusal::Network)?;
        receipt.check(b, self.now()?)?;
        Ok(receipt)
    }
    fn distribution(&self, b: &Binding) -> Result<EnrolledLinuxDistribution> {
        self.checked(b)?;
        Ok(self.inputs.profile.distribution)
    }
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>> {
        Ok(Arc::new(self.clone()))
    }
    // Actor-only kernel observations never travel on the service records lane.
    fn child(&self, _: &Binding, _: Id) -> Result<ChildProbe> {
        Err(Refusal::Child)
    }
    fn watchdog(&self, _: &Binding) -> Result<Arc<dyn GuestWatchdog>> {
        Err(Refusal::GateClosed)
    }
    fn cgroup_root(&self, _: &Binding) -> Result<CgroupRootCandidate> {
        Err(Refusal::Hierarchy)
    }
}

impl GuestMediaSource for Installed {
    fn held_immutable(&self, b: &Binding, role: VerityRole) -> Result<(HeldImmutable, File)> {
        self.checked(b)?;
        let index = match role {
            VerityRole::Executable => 0,
            VerityRole::UefiCode => 1,
        };
        let (file, asset) = self.inputs.profile.asset(&self.inputs.directories, index)?;
        require(
            asset
                == if role == VerityRole::Executable {
                    b.assets.qemu
                } else {
                    b.assets.code
                },
        )?;
        Ok((
            HeldImmutable {
                identity: asset.held,
                anchor: asset.anchor,
                readonly_regular: true,
                measured_verity: asset.verity,
            },
            file,
        ))
    }
    fn launcher(&self, b: &Binding) -> Result<(File, Vec<CString>)> {
        self.checked(b)?;
        let p = &self.inputs.profile;
        let file = p.asset(&self.inputs.directories, 2)?.0;
        let argv = p
            .argv
            .iter()
            .map(|v| CString::new(v.as_str()).map_err(|_| BAD))
            .collect::<Result<_>>()?;
        Ok((file, argv))
    }
    fn birth_media(&self, b: &Binding) -> Result<GuestMedia> {
        self.birth_media_until(b, b.validity.operation.monotonic)
    }
    fn birth_media_until(&self, b: &Binding, cutoff: std::time::Instant) -> Result<GuestMedia> {
        let (run, facts) = self.checked(b)?;
        let auth = LedgerAuthority {
            scope: self.scope,
            storage_writer: self.grants.current()?,
        };
        let row = GuestLedger::read_records(&self.store, &auth, Some(&run.query))?.ok_or(BAD)?;
        let req = run.boot.request;
        require(
            row.phase == AttemptPhase::Reserved
                && row.revision == 1
                && row.charge == charge(b)?
                && row.endpoints == (facts.endpoints.monitor, facts.endpoints.guest)
                && row.run_meta
                    == (
                        run.clone.operation,
                        run.boot.epoch,
                        req.activity,
                        req.worker,
                        req.transport,
                    )
                && !row.sticky_charge
                && row.foreign_member_evidence.is_none(),
        )?;
        let (p, d) = (&self.inputs.profile, &self.inputs.directories);
        let qemu = p.asset(d, 0)?.0;
        let code = p.asset(d, 1)?.0;
        let golden = p.golden(d, &run)?.0;
        let [disk, vars, seed] = self
            .custody
            .guest_files(
                run.clone,
                run.boot,
                cutoff.min(b.validity.operation.monotonic),
            )
            .map_err(|_| Refusal::Storage)?;
        require(p.measure(&seed) == Some(b.assets.seed.verity))?;
        self.checked(b)?;
        Ok(GuestMedia {
            qemu: qemu.into(),
            code: code.into(),
            seed: seed.into(),
            disk: disk.into(),
            vars: vars.into(),
            golden: Some(golden.into()),
        })
    }
    fn dispose(&self, _: &OfflineTestVm) -> Result<bool> {
        // Only the server has the served request's deadline and both fences.
        Err(Refusal::GateClosed)
    }
}
